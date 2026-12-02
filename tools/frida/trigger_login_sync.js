/*
 * 构造真机自身的 smssend RpcRequest，走 MTOPWrapper.post() 同步发请求，
 * hook processMtopResponse 抓真实网关响应。避开 registerClass callback 难题。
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
    } catch (e) { out.err = String(e); }
    return out;
  }
  Java.perform(function () {
    // hook 同步响应
    try {
      var MW = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
      MW.processMtopResponse.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var out = ov.apply(this, arguments);
          try {
            var resp = arguments[0];
            console.log('[SYNC_RESP] ' + JSON.stringify(resp ? respDetail(resp) : {}));
          } catch (e) { }
          return out;
        };
      });
      console.log('[HOOK] processMtopResponse ok');
      MW.buildMtopRequest.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var out = ov.apply(this, arguments);
          try {
            var d = jstr(out.getData());
            var FW = Java.use('java.io.FileWriter'); var f = FW.$new('/data/data/com.taobao.taobao/login_data.json');
            f.write(d); f.close();
            console.log('[DATA] saved len=' + d.length + ' tail=' + d.slice(-600));
          } catch (e) { console.log('[DATA] err=' + String(e)); }
          return out;
        };
      });
    } catch (e) { console.log('[HOOK] processMtopResponse err=' + String(e)); }

    setTimeout(function () {
      Java.perform(function () {
        try {
          var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
          var BP = Java.use('com.ali.user.mobile.model.LoginBaseParam').$new();
          BP.loginId = '15900000000';
          BP.countryCode = '86'; BP.phoneCode = '';
          BP.sdkTraceId = 'sms_sync_' + Date.now();
          BP.site = 0; BP.hid = 0;
          BP.ext = Java.use('java.util.HashMap').$new();
          BP.source = 'taobao'; BP.scene = 'login'; BP.tokenType = 'Login';
          var req = LC.getInstance().buildSendSmsByLoginRequest(BP, false);
          console.log('[TRIGGER] built req api=' + jstr(req.API_NAME) + ' params=' + jstr(req.paramValues));
          var DefResp = Java.use('com.ali.user.mobile.rpc.login.model.DefaultLoginResponseData');
          var MW = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
          var r = MW.getInstance().post(req, DefResp.class);
          console.log('[TRIGGER] post ret=' + jstr(r));
        } catch (e) { console.log('[TRIGGER] err=' + String(e)); }
      });
    }, 22000);
  });
})();
