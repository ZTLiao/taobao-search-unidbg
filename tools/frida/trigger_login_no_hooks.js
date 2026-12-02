/*
 * 仅触发真机 App 自身 smssend，不安装任何 hook。
 * 与 frida_rpc_bridge.py 并行使用：桥接侧已挂 buildParams/header/net 捕获，
 * 这里只负责制造一次真实登录请求，供桥接抓 ground truth。
 */
(function () {
  setTimeout(function () {
    Java.perform(function () {
      try {
        var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
        var BP = Java.use('com.ali.user.mobile.model.LoginBaseParam').$new();
        BP.loginId = '15900000000';
        BP.countryCode = '86';
        BP.phoneCode = '';
        BP.sdkTraceId = 'gt_' + Date.now();
        BP.site = 0;
        BP.hid = 0;
        BP.ext = Java.use('java.util.HashMap').$new();
        BP.source = 'taobao';
        BP.scene = 'login';
        BP.tokenType = 'Login';
        var req = LC.getInstance().buildSendSmsByLoginRequest(BP, false);
        console.log('[GT] built api=' + String(req.API_NAME));
        var DefResp = Java.use('com.ali.user.mobile.rpc.login.model.DefaultLoginResponseData');
        var MW = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
        var r = MW.getInstance().post(req, DefResp.class);
        console.log('[GT] post ret=' + String(r));
      } catch (e) {
        console.log('[GT] err=' + String(e));
      }
    });
  }, 3000);
})();
