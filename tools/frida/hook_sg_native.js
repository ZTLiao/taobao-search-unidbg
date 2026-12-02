/*
 * Hook SecurityGuard 插件 dex 里的 com.taobao.wireless.security.adapter.JNICLibrary
 * 的 native doCommandNative(int, Object...)，抓真机 70102 签名 / 20102 WUA 的
 * ground truth（入参 + 返回值）。
 *
 * 该类由插件 DexClassLoader 动态加载，不在主 classloader，必须用
 * Java.enumerateClassLoaders 找到能加载它的 loader 再 Java.ClassFactory.use。
 *
 * 输出通过 console.log 打 "[SG_NATIVE] ..."，由 Python 侧收集。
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
      // Java object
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
      JC.doCommandNative.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var cmd = arguments[0];
          var args = [];
          try {
            for (var i = 1; i < arguments.length; i++) args.push(dumpObj(arguments[i]));
          } catch (e) { args = ['ARGS_ERR:' + String(e)]; }
          var ret = ov.apply(this, arguments);
          if (cmd === 70102 || cmd === 20102 || cmd === 10102) {
            console.log('[SG_NATIVE] cmd=' + cmd + ' loader=' + label
              + ' args=' + JSON.stringify(args)
              + ' ret=' + JSON.stringify(dumpObj(ret)));
          }
          return ret;
        };
      });
      console.log('[SG_NATIVE] HOOK_OK loader=' + label);
      return true;
    } catch (e) {
      return false;
    }
  }

  Java.perform(function () {
    var hooked = false;
    try {
      Java.enumerateClassLoadersSync().forEach(function (loader) {
        if (hooked) return;
        if (hookInLoader(loader, jstr(loader))) hooked = true;
      });
    } catch (e) {
      console.log('[SG_NATIVE] enumerate err=' + String(e));
    }
    // 兜底：直接尝试默认 loader
    if (!hooked) {
      try {
        if (hookInLoader(Java.classFactory.loader, 'default')) hooked = true;
      } catch (e) { }
    }
    console.log('[SG_NATIVE] RESULT hooked=' + hooked);
  });
})();
