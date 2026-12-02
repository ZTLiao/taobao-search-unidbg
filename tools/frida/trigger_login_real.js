/*
 * 用真实的 RpcRequestCallback 触发真机 sendSmsByLogin，让请求真正发出，
 * 同时 hook MTOPWrapper$1 listener 抓响应 MtopResponse。
 * 接口签名（反射确认）：
 *   RpcRequestCallback.onSuccess(RpcResponse) / onError(RpcResponse)
 *   MTOPWrapper$1.onSuccess(int, MtopResponse, BaseOutDo, Object) 等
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
      if (typeof resp.getData === 'function') out.data = jstr(resp.getData()).slice(0, 500);
      if (typeof resp.getHeaderLine === 'function') {
        ['bxpunish', 'bx-retry', 'bxuuid', 'Location', 'Set-Cookie'].forEach(function (k) {
          try { var v = resp.getHeaderLine(k); if (v) out[k] = jstr(v); } catch (e) { }
        });
      }
    } catch (e) { out.err = String(e); }
    return out;
  }

  function install() {
    // hook listener
    try {
      var C = Java.use('com.ali.user.mobile.impl.MTOPWrapper$1');
      ['onSuccess', 'onError', 'onSystemError'].forEach(function (m) {
        if (!C[m]) return;
        C[m].overloads.forEach(function (ov) {
          ov.implementation = function () {
            var resp = null;
            for (var i = 0; i < arguments.length; i++) {
              if (arguments[i] && typeof arguments[i].getRetCode === 'function') { resp = arguments[i]; break; }
            }
            console.log('[LISTENER] ' + m + ' ' + JSON.stringify(resp ? respDetail(resp) : {}));
            return ov.apply(this, arguments);
          };
        });
      });
      console.log('[HOOK] listener ok');
    } catch (e) { console.log('[HOOK] listener err=' + String(e)); }

    // 触发真实发码
    setTimeout(function () {
      Java.perform(function () {
        try {
          var RP = Java.use('com.ali.user.mobile.rpc.RpcResponse');
          var CB = Java.registerClass({
            name: 'com.taobao.search.frida.RealCb' + Date.now(),
            implements: [Java.use('com.ali.user.mobile.callback.RpcRequestCallback')],
            methods: {
              onSuccess: [{
                returnType: 'void',
                argumentTypes: [RP.class],
                implementation: function (r) {
                  console.log('[CB] onSuccess ' + jstr(r).slice(0, 600));
                }
              }],
              onError: [{
                returnType: 'void',
                argumentTypes: [RP.class],
                implementation: function (r) {
                  console.log('[CB] onError ' + jstr(r).slice(0, 600));
                }
              }]
            }
          });
          var cb = CB.$new();
          var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
          var BP = Java.use('com.ali.user.mobile.model.LoginBaseParam').$new();
          BP.loginId = '15900000000';
          BP.countryCode = '86';
          BP.phoneCode = '86';
          BP.sdkTraceId = 'sms_real_' + Date.now();
          BP.site = 0;
          BP.hid = 0;
          BP.ext = Java.use('java.util.HashMap').$new();
          BP.source = 'taobao';
          BP.scene = 'login';
          BP.tokenType = 'Login';
          console.log('[TRIGGER] sendSmsByLogin with REAL callback');
          LC.getInstance().sendSmsByLogin(BP, cb);
        } catch (e) { console.log('[TRIGGER] err=' + String(e)); }
      });
    }, 15000);
  }

  Java.perform(install);
})();
