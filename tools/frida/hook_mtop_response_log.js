/*
 * 抓真机登录 API 的网关返回：hook MtopResponse.getRetCode / getRetMsg / toString，
 * 以及 LoginTLogAdapter.e（会打印 receive MtopResponse + response.toString）。
 * 用 enumerateClassLoaders 定位多 dex 里的 MtopResponse。
 */
(function () {
  function jstr(o) {
    if (o === null || o === undefined) return '';
    try { return String(o.toString()); } catch (e) { return '<unprintable>'; }
  }

  function tryHookMtopResponse(loader, label) {
    try {
      var f = Java.ClassFactory.get(loader);
      var MR = f.use('mtopsdk.mtop.domain.MtopResponse');
      var apiField = null;
      try { apiField = MR.class.getDeclaredField('apiName'); } catch (e) { }
      if (MR.getRetCode) {
        MR.getRetCode.overloads.forEach(function (ov) {
          ov.implementation = function () {
            var code = ov.apply(this, arguments);
            var msg = '';
            try { msg = jstr(this.getRetMsg()); } catch (e) { }
            // 只看失败响应，避免刷屏；同时打印 api 帮助识别是登录 API
            if (code && (String(code).indexOf('FAIL') >= 0 || String(code).indexOf('SUCCESS') >= 0)) {
              console.log('[MR] getRetCode=' + code + ' retMsg=' + msg.slice(0, 200)
                + ' obj=' + jstr(this).slice(0, 400));
            }
            return code;
          };
        });
      }
      console.log('[MR] HOOK_OK loader=' + label);
      return true;
    } catch (e) { return false; }
  }

  Java.perform(function () {
    // LoginTLogAdapter.e
    try {
      var LTA = Java.use('com.taobao.login4android.log.LoginTLogAdapter');
      LTA.e.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var tag = arguments.length > 0 ? jstr(arguments[0]) : '';
          var msg = arguments.length > 1 ? jstr(arguments[1]) : '';
          if (msg.indexOf('MtopResponse') >= 0 || tag.indexOf('login_optimize') >= 0
              || msg.indexOf('FAIL_') >= 0 || msg.indexOf('punish') >= 0 || msg.indexOf('x5sec') >= 0) {
            console.log('[MTOP_LOG] tag=' + tag + ' msg=' + msg.slice(0, 2000));
          }
          return ov.apply(this, arguments);
        };
      });
      console.log('[MTOP_LOG] HOOK_OK overloads=' + LTA.e.overloads.length);
    } catch (e) { console.log('[MTOP_LOG] err=' + String(e)); }

    // MtopResponse in multi-dex
    var hooked = false;
    try {
      Java.enumerateClassLoadersSync().forEach(function (loader) {
        if (hooked) return;
        if (tryHookMtopResponse(loader, jstr(loader).slice(0, 80))) hooked = true;
      });
    } catch (e) { console.log('[MR] enumerate err=' + String(e)); }
    console.log('[MR] RESULT hooked=' + hooked);
  });
})();
