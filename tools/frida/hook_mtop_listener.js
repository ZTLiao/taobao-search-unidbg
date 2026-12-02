/*
 * Hook MTOPWrapper$1 (MtopListener) 的 onSuccess/onError/onSystemError，
 * 抓真机登录 API (smssend/smslogin) 的网关响应 MtopResponse 全文。
 * 签名来自反射：
 *   onSuccess(int, MtopResponse, BaseOutDo, Object)
 *   onError(int, MtopResponse, Object)
 *   onSystemError(int, MtopResponse, Object)
 */
(function () {
  function jstr(o) {
    if (o === null || o === undefined) return '';
    try { return String(o.toString()); } catch (e) { return '<unprintable>'; }
  }
  function respDetail(resp) {
    var out = {};
    try {
      if (typeof resp.getRetCode === 'function') out.code = jstr(resp.getRetCode());
      if (typeof resp.getRetMsg === 'function') out.msg = jstr(resp.getRetMsg());
      if (typeof resp.getData === 'function') out.data = jstr(resp.getData()).slice(0, 400);
      if (typeof resp.getHeaderLine === 'function') {
        ['bxpunish', 'bx-retry', 'bxuuid', 'Location', 'Set-Cookie'].forEach(function (k) {
          try { var v = resp.getHeaderLine(k); if (v) out[k] = jstr(v); } catch (e) { }
        });
      }
    } catch (e) { out.err = String(e); }
    return out;
  }
  Java.perform(function () {
    try {
      var C = Java.use('com.ali.user.mobile.impl.MTOPWrapper$1');
      ['onSuccess', 'onError', 'onSystemError'].forEach(function (m) {
        if (!C[m]) return;
        C[m].overloads.forEach(function (ov) {
          ov.implementation = function () {
            var resp = null;
            for (var i = 0; i < arguments.length; i++) {
              var a = arguments[i];
              if (a && typeof a.getRetCode === 'function') { resp = a; break; }
            }
            var d = resp ? respDetail(resp) : { note: jstr(arguments[0]).slice(0, 200) };
            console.log('[LISTENER] ' + m + ' ' + JSON.stringify(d));
            return ov.apply(this, arguments);
          };
        });
      });
      console.log('[LISTENER] HOOK_OK MTOPWrapper$1');
    } catch (e) { console.log('[LISTENER] err=' + String(e)); }
  });
})();
