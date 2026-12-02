/*
 * Hook 真机淘宝登录 SDK 的响应处理，抓 smssend/smslogin 的真实网关返回。
 * 目标：判断真机 App 自己发码是否被 TMD/Baxia 或 USER_VALIDATE 拦截。
 *
 * Hook 点：
 *  - MTOPWrapper.processMtopResponse(MtopResponse, Class) -> 打印 retCode/retMsg/headers
 *  - MtopResponse.getRetCode() 兜底
 */
(function () {
  function jstr(o) {
    if (o === null || o === undefined) return '';
    try { return String(o.toString()); } catch (e) { return '<unprintable>'; }
  }
  function respInfo(resp) {
    var out = {};
    try {
      if (typeof resp.getRetCode === 'function') out.retCode = jstr(resp.getRetCode());
      if (typeof resp.getRetMsg === 'function') out.retMsg = jstr(resp.getRetMsg());
      if (typeof resp.getHeaderLine === 'function') {
        ['bxpunish', 'bx-retry', 'bxuuid', 'Location', 'Set-Cookie', 'm-pv'].forEach(function (k) {
          try { var v = resp.getHeaderLine(k); if (v) out[k] = jstr(v); } catch (e) { }
        });
      }
      if (typeof resp.getData === 'function') out.data = jstr(resp.getData());
      if (typeof resp.is41XResult === 'function') out.is41X = resp.is41XResult();
    } catch (e) { out.err = String(e); }
    return out;
  }

  Java.perform(function () {
    var hooked = false;
    try {
      var MW = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
      MW.processMtopResponse.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var resp = arguments[0];
          var info = respInfo(resp);
          console.log('[LOGIN_RESP] processMtopResponse retCode=' + (info.retCode || '')
            + ' is41X=' + info.is41X + ' bxpunish=' + (info.bxpunish || 'none')
            + ' retMsg=' + (info.retMsg || '') + ' data=' + (info.data || '').slice(0, 300));
          return ov.apply(this, arguments);
        };
      });
      hooked = true;
      console.log('[LOGIN_RESP] HOOK_OK processMtopResponse');
    } catch (e) { console.log('[LOGIN_RESP] MTOPWrapper err=' + String(e)); }

    // remoteBusiness 是异步路径，也 hook 它的回调
    try {
      var MW2 = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
      if (MW2.remoteBusiness) {
        MW2.remoteBusiness.overloads.forEach(function (ov) {
          ov.implementation = function () {
            console.log('[LOGIN_RESP] remoteBusiness invoked args=' + arguments.length);
            return ov.apply(this, arguments);
          };
        });
      }
    } catch (e) { }

    console.log('[LOGIN_RESP] RESULT hooked=' + hooked);
  });
})();
