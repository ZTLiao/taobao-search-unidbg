/*
 * 真机 WUA 动态调试：抓 SG JNICLibrary.doCommandNative(20102) 的现场入参与返回，
 * 并通过 App 自身的 LoginComponent + MTOPWrapper 触发一次 smssend，
 * 让 getSecurityBodyDataEx -> doCommandNative(20102) 在真机现场执行。
 *
 * 依赖 hook_full_bundle.js 提供的 frida-java-bridge 前缀（Frida 17 不再内置 Java）。
 * 由 build_rpc_bundle.py 拼成 wua_dynamic_probe_bundle.js 后加载。
 */
(function () {
  function jstr(o) {
    if (o === null || o === undefined) return '';
    try { return String(o.toString()); } catch (e) { return '<unprintable>'; }
  }
  function dumpObj(o) {
    if (o === null || o === undefined) return null;
    try {
      if (Array.isArray(o)) {
        var a = [];
        for (var i = 0; i < o.length; i++) a.push(dumpObj(o[i]));
        return a;
      }
      if (typeof o === 'number' || typeof o === 'string' || typeof o === 'boolean') return o;
      var cls = o.getClass ? jstr(o.getClass().getName()) : '';
      if (cls.indexOf('java.lang.String') >= 0) return jstr(o);
      if (cls.indexOf('Integer') >= 0 || cls.indexOf('Long') >= 0) return jstr(o);
      if (typeof o.keySet === 'function') {
        var out = {}, ks = o.keySet().toArray();
        for (var k = 0; k < ks.length; k++) out[jstr(ks[k])] = jstr(o.get(ks[k]));
        return { _map: out };
      }
      if (typeof o.length === 'number' && typeof o.get === 'function') {
        var arr = [];
        for (var j = 0; j < Math.min(o.length, 64); j++) arr.push(jstr(o.get(j)));
        return { _list: arr };
      }
      return { _cls: cls, _str: jstr(o) };
    } catch (e) { return { _err: String(e) }; }
  }

  function hookInLoader(loader, label) {
    try {
      var factory = Java.ClassFactory.get(loader);
      var JC = factory.use('com.taobao.wireless.security.adapter.JNICLibrary');
      var n = 0;
      JC.doCommandNative.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var cmd = arguments[0];
          var args = [];
          try {
            for (var i = 1; i < arguments.length; i++) args.push(dumpObj(arguments[i]));
          } catch (e) { args = ['ARGS_ERR:' + String(e)]; }
          var ret = ov.apply(this, arguments);
          if (cmd === 70102 || cmd === 20102 || cmd === 10102) {
            var line = '[SG_NATIVE] cmd=' + cmd + ' loader=' + label
              + ' args=' + JSON.stringify(args)
              + ' ret=' + JSON.stringify(dumpObj(ret));
            console.log(line);
            try { send(line); } catch (e) { }
          }
          return ret;
        };
        n++;
      });
      console.log('[SG_NATIVE] HOOK_OK loader=' + label + ' overloads=' + n);
      return true;
    } catch (e) {
      return false;
    }
  }

  var javaHookAttempts = 0;
  function hookJavaNow() {
    var hooked = 0;
    try {
      Java.enumerateClassLoadersSync().forEach(function (loader) {
        if (hookInLoader(loader, jstr(loader))) hooked++;
      });
    } catch (e) {
      console.log('[SG_NATIVE] enumerate err=' + String(e));
    }
    if (hooked === 0) {
      try {
        if (hookInLoader(Java.classFactory.loader, 'default')) hooked = 1;
      } catch (e) { }
    }
    javaHookAttempts++;
    console.log('[SG_NATIVE] RESULT hookedLoaders=' + hooked + ' attempt=' + javaHookAttempts);
    if (hooked === 0 && javaHookAttempts < 60) {
      setTimeout(function () { Java.perform(hookJavaNow); }, 500);
    }
  }
  Java.perform(hookJavaNow);
})();

/*
 * 冷启动时 SG 插件 dex 尚未加载，Java 层 hook 可能失败。
 * bundle 前缀已把 doCommandNative 的 native 函数指针暴露到
 * globalThis.__sgDoCommandNative，这里直接在 native 入口抓 20102。
 */
(function () {
  var installed = false;

  function jniFn(envPtr, index, ret, args) {
    var vtable = envPtr.readPointer();
    return new NativeFunction(
      vtable.add(index * Process.pointerSize).readPointer(),
      ret || 'pointer',
      args || ['pointer', 'pointer', 'pointer']
    );
  }
  function jstringToJs(envPtr, jstr) {
    if (jstr.isNull()) return 'null';
    var f = jniFn(envPtr, 169, 'pointer', ['pointer', 'pointer', 'pointer']);
    var c = f(envPtr, jstr, ptr(0));
    var s = c === null || c.isNull() ? 'null' : c.readUtf8String();
    var rel = jniFn(envPtr, 170, 'void', ['pointer', 'pointer', 'pointer']);
    try { rel(envPtr, jstr, c); } catch (e) { }
    return s;
  }
  function jobjectToString(envPtr, obj) {
    if (obj.isNull()) return 'null';
    var fGetClass = jniFn(envPtr, 31, 'pointer', ['pointer', 'pointer']);
    var clazz = fGetClass(envPtr, obj);
    if (clazz.isNull()) return '<no-class>';
    var fGetMID = jniFn(envPtr, 33, 'pointer', ['pointer', 'pointer', 'pointer', 'pointer']);
    var mid = fGetMID(envPtr, clazz, Memory.allocUtf8String('toString'),
      Memory.allocUtf8String('()Ljava/lang/String;'));
    if (mid.isNull()) return '<no-mid>';
    var fCall = jniFn(envPtr, 34, 'pointer', ['pointer', 'pointer', 'pointer']);
    var jstr = fCall(envPtr, obj, mid);
    return jstringToJs(envPtr, jstr);
  }
  function readArgs(envPtr, arr) {
    var out = [];
    try {
      var fLen = jniFn(envPtr, 171, 'int32', ['pointer', 'pointer']);
      var fGet = jniFn(envPtr, 173, 'pointer', ['pointer', 'pointer', 'pointer']);
      var n = fLen(envPtr, arr);
      if (n && n.toInt32) n = n.toInt32();
      for (var i = 0; i < n; i++) {
        var elem = fGet(envPtr, arr, ptr(i));
        out.push(elem.isNull() ? 'null' : jobjectToString(envPtr, elem));
      }
    } catch (e) {
      out.push('ARGS_ERR:' + String(e));
    }
    return out;
  }
  function install(fnPtr) {
    Interceptor.attach(fnPtr, {
      onEnter: function (args) {
        this.env = args[0];
        this.cmd = args[2].toInt32();
        this.argsArr = args[3];
      },
      onLeave: function (retval) {
        if (this.cmd !== 20102) return;
        var args = readArgs(this.env, this.argsArr);
        var ret = retval.isNull() ? 'null' : jobjectToString(this.env, retval);
        var line = '[SG_NATIVE] cmd=20102 source=native args='
          + JSON.stringify(args) + ' ret=' + JSON.stringify(ret);
        console.log(line);
        try { send(line); } catch (e) { }
      }
    });
    console.log('[SG_NATIVE] native 20102 dump installed fnPtr=' + fnPtr);
    installed = true;
  }
  function tryInstall() {
    if (installed) return;
    var fnPtr = globalThis.__sgDoCommandNative;
    if (fnPtr) {
      try { install(fnPtr); } catch (e) {
        console.log('[SG_NATIVE] native install err=' + String(e));
      }
    } else {
      setTimeout(tryInstall, 100);
    }
  }
  tryInstall();
})();

(function () {
  function jstr(o) {
    if (o === null || o === undefined) return '';
    try { return String(o.toString()); } catch (e) { return '<unprintable>'; }
  }

  Java.perform(function () {
    // 观测 MTOP 返回的 data，确认触发链确实走到网关
    try {
      var MW = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
      MW.processMtopResponse.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var out = ov.apply(this, arguments);
          try {
            var resp = arguments[0];
            var code = resp && typeof resp.getRetCode === 'function' ? jstr(resp.getRetCode()) : '';
            var msg = resp && typeof resp.getRetMsg === 'function' ? jstr(resp.getRetMsg()) : '';
            console.log('[SYNC_RESP] code=' + code + ' msg=' + msg);
          } catch (e) { }
          return out;
        };
      });
      console.log('[TRIGGER] processMtopResponse hook ok');
    } catch (e) {
      console.log('[TRIGGER] processMtopResponse hook err=' + String(e));
    }

    // 直接调用 App 自带的 SecurityGuardManagerWraper.getSecurityBodyOpen，
    // 不依赖登录页/网关，避免网络与业务校验影响 WUA 生成。
    [12000, 32000, 45000].forEach(function (delay, idx) {
      setTimeout(function () {
        Java.perform(function () {
          try {
            var W = Java.use('com.ali.user.mobile.security.SecurityGuardManagerWraper');
            var t = Java.use('java.lang.System').currentTimeMillis();
            var wua = W.getSecurityBodyOpen(t, '21646297');
            console.log('[TRIGGER] direct WUA[' + idx + '] t=' + jstr(t) + ' ret=' + jstr(wua));
            try { send('[TRIGGER] direct WUA[' + idx + '] ret=' + jstr(wua)); } catch (e) { }
          } catch (e) {
            console.log('[TRIGGER] direct WUA[' + idx + '] err=' + String(e));
          }
        });
      }, delay);
    });

    // 同时走一次真实登录请求，验证 WUA 在业务链中的实际注入
    var rounds = [22000];
    rounds.forEach(function (delay, idx) {
      setTimeout(function () {
        Java.perform(function () {
          try {
            var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
            var BP = Java.use('com.ali.user.mobile.model.LoginBaseParam').$new();
            BP.loginId = '15900000000';
            BP.countryCode = '86';
            BP.phoneCode = '';
            BP.sdkTraceId = 'wua_dyn_' + Date.now() + '_' + idx;
            BP.site = 0;
            BP.hid = 0;
            BP.ext = Java.use('java.util.HashMap').$new();
            BP.source = 'taobao';
            BP.scene = 'login';
            BP.tokenType = 'Login';
            var req = LC.getInstance().buildSendSmsByLoginRequest(BP, false);
            console.log('[TRIGGER] round=' + idx + ' built req api=' + jstr(req.API_NAME));
            var DefResp = Java.use('com.ali.user.mobile.rpc.login.model.DefaultLoginResponseData');
            var MW = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
            var r = MW.getInstance().post(req, DefResp.class);
            console.log('[TRIGGER] round=' + idx + ' post ret=' + jstr(r));
          } catch (e) {
            console.log('[TRIGGER] round=' + idx + ' err=' + String(e));
          }
        });
      }, delay);
    });
  });
})();
