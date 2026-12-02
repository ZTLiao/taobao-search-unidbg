/*
 * 真机 x-umt / UMID token 抓取脚本（frida 17 + java bridge bundle）。
 *
 * 抓取路径（按可靠性排序）：
 *   1) 主动调用 IUMIDComponent.getSecurityToken() / getCachedSecurityToken() —— 直接拿 UMID token
 *   2) hook InnerProtocolParamBuilderImpl.buildParams —— 抓 x-umt / umt 出参
 *   3) hook 网络层 setHeadField —— 抓真实发出的 x-umt 头（ground truth）
 *
 * 通过 rpc.exports.capture() 返回结果 JSON。
 */
var CAP = { umidToken: null, cachedToken: null, buildParams: {}, headers: {}, errors: [], device: {} };

function safeStr(o) { try { return String(o); } catch (e) { return '<err>'; } }
function mapToObject(m) {
  var o = {};
  try {
    var it = m.entrySet().iterator();
    while (it.hasNext()) { var e = it.next(); o[safeStr(e.getKey())] = safeStr(e.getValue()); }
  } catch (e) {}
  return o;
}

function appContext() {
  try { return Java.use('com.taobao.tao.Globals').getApplication(); } catch (e) {}
  try { return Java.use('android.app.ActivityThread').currentApplication().getApplicationContext(); } catch (e) {}
  return null;
}

/** 1) 主动调用 UMID 组件拿 token */
function grabUmid() {
  try {
    var SGM = Java.use('com.alibaba.wireless.security.open.SecurityGuardManager');
    var ctx = appContext();
    var mgr = ctx ? SGM.getInstance(ctx) : SGM.getInstance();
    if (!mgr) { CAP.errors.push('SecurityGuardManager.getInstance 返回 null'); return; }
    var comp = null;
    try { comp = mgr.getUMIDComp(); } catch (e) { CAP.errors.push('getUMIDComp: ' + e); }
    if (comp) {
      try { CAP.umidToken = safeStr(comp.getSecurityToken()); } catch (e) { CAP.errors.push('getSecurityToken: ' + e); }
      try { CAP.cachedToken = safeStr(comp.getCachedSecurityToken()); } catch (e) {}
      try { CAP.device.umidInit = comp.isTokenValid ? comp.isTokenValid() : null; } catch (e) {}
    }
    // 兼容组件实现在 middletier 里的情况
    try {
      var UMID = Java.use('com.alibaba.wireless.security.open.umid.IUMIDComponent');
      if (!CAP.umidToken || CAP.umidToken.indexOf('null') === 0) {
        var impls = Java.choose; // 仅占位，实际靠上面 getUMIDComp
      }
    } catch (e) {}
  } catch (e) { CAP.errors.push('grabUmid: ' + e); }
}

/** 2) buildParams 出参里的 umt/x-umt */
function hookBuildParams() {
  try {
    var IPB = Java.use('mtopsdk.mtop.protocol.builder.impl.InnerProtocolParamBuilderImpl');
    IPB.buildParams.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var out = ov.apply(this, arguments);
        try {
          var p = mapToObject(out);
          ['umt', 'x-umt', 'utdid', 'deviceId', 'ttid', 'appKey', 'sid'].forEach(function (k) {
            if (p[k]) CAP.buildParams[k] = p[k];
          });
        } catch (e) {}
        return out;
      };
    });
    CAP.hookBuildParams = 'ok';
  } catch (e) { CAP.hookBuildParams = 'pending: ' + e; }
}

/** 3) 网络层真实请求头 */
function hookHeaders() {
  try {
    var MSG = Java.use('mtopsdk.mtop.protocol.entity.RequestImpl');
    var setters = ['setHeadField', 'addHeader'];
    setters.forEach(function (fn) {
      try {
        if (!MSG[fn]) return;
        MSG[fn].overloads.forEach(function (ov) {
          ov.implementation = function () {
            try {
              if (arguments.length >= 2) {
                var k = safeStr(arguments[0]).toLowerCase();
                if (k === 'x-umt' || k === 'umt') CAP.headers[k] = safeStr(arguments[1]);
              }
            } catch (e) {}
            return ov.apply(this, arguments);
          };
        });
      } catch (e) {}
    });
    CAP.hookHeaders = 'ok';
  } catch (e) { CAP.hookHeaders = 'pending: ' + e; }
}

Java.perform(function () {
  grabUmid();
  hookBuildParams();
  hookHeaders();
});

rpc.exports = {
  capture: function () {
    Java.perform(function () { grabUmid(); });
    return JSON.stringify(CAP);
  },
  ping: function () { return 'pong'; }
};
