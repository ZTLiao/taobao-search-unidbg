/*
 * 抓淘宝 App 登录完整链路的 ground truth。
 * 不破解验证码；只 hook App 自身合法调用，落盘请求/签名/设备态。
 *
 * 加载后调用：
 *   script.exports_sync.dump()
 *   script.exports_sync.sendSms('15900000000')
 *   script.exports_sync.smsLogin('15900000000','123456','sid')
 */

var C = {
  events: [],
  rpcRequests: [],
  mtopRequests: [],
  params: null,
  w4jMaps: null,
  signHeaders: null,
  device: {},
  hookStatus: []
};

function jstr(o) {
  if (o === null || o === undefined) return '';
  try { return String(o.toString()); } catch (e) { return '<unprintable>'; }
}
function mapToObject(m) {
  var out = {};
  if (!m || typeof m.keySet !== 'function') return out;
  try {
    var ks = m.keySet().toArray();
    for (var i = 0; i < ks.length; i++) {
      var k = jstr(ks[i]);
      out[k] = jstr(m.get(ks[i]));
    }
  } catch (e) { out._error = String(e); }
  return out;
}
function listToArray(l) {
  var out = [];
  if (!l) return out;
  try {
    var AL = Java.use('java.util.ArrayList');
    var list = Java.cast(l.value !== undefined ? l.value : l, AL);
    var n = list.size();
    for (var i = 0; i < n; i++) out.push(jstr(list.get(i)));
  } catch (e) { out.push('ERR:' + String(e)); }
  return out;
}
function field(o, name) {
  if (!o) return '';
  try {
    var f = o.getClass().getDeclaredField(name);
    f.setAccessible(true);
    return jstr(f.get(o));
  } catch (e) { return ''; }
}
function dumpRpcRequest(r) {
  if (!r) return null;
  var names = listToArray(fieldObj(r, 'paramNames'));
  var values = listToArray(fieldObj(r, 'paramValues'));
  var params = {};
  for (var i = 0; i < names.length; i++) params[names[i]] = values[i] || '';
  return {
    API_NAME: field(r, 'API_NAME'),
    VERSION: field(r, 'VERSION'),
    requestSite: field(r, 'requestSite'),
    NEED_ECODE: field(r, 'NEED_ECODE'),
    NEED_SESSION: field(r, 'NEED_SESSION'),
    onlineDomain: field(r, 'onlineDomain'),
    preDomain: field(r, 'preDomain'),
    dailyDomain: field(r, 'dailyDomain'),
    params: params
  };
}
function fieldObj(o, name) {
  try {
    var f = o.getClass().getDeclaredField(name);
    f.setAccessible(true);
    return f.get(o);
  } catch (e) { return null; }
}
function dumpLoginBaseParam(p) {
  if (!p) return null;
  var out = {};
  ['loginId','countryCode','phoneCode','smsCode','smsSid','sdkTraceId','site','hid',
   'source','scene','appId','tokenType','utPageName','loginSourceType'].forEach(function (k) {
    out[k] = field(p, k);
  });
  try { out.ext = mapToObject(fieldObj(p, 'ext')); } catch (e) { out.ext = {}; }
  return out;
}
function dumpArray(args) {
  var out = [];
  if (!args) return out;
  try {
    for (var i = 0; i < args.length; i++) {
      var v = args[i];
      if (v && typeof v.keySet === 'function') out.push(mapToObject(v));
      else out.push(jstr(v));
    }
  } catch (e) { out.push('ERR:' + String(e)); }
  return out;
}
function push(kind, data) {
  try {
    data.kind = kind;
    data.ts = Date.now();
    C.events.push(data);
    if (C.events.length > 200) C.events.shift();
  } catch (e) { }
}

function installLoginHooks() {
  try {
    var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
    ['buildSendSmsByLoginRequest','buildSmsLoginRequest'].forEach(function (name) {
      LC[name].overloads.forEach(function (ov) {
        ov.implementation = function () {
          var ret = ov.apply(this, arguments);
          try {
            var d = dumpRpcRequest(ret);
            C.rpcRequests.push(d);
            push(name, {
              param: dumpLoginBaseParam(arguments[0]),
              nick: arguments.length > 1 ? arguments[1] : false,
              request: d
            });
          } catch (e) { push('hookError', { where: name, error: String(e) }); }
          return ret;
        };
      });
    });
    C.hookStatus.push('LoginComponent: ok');
  } catch (e) { C.hookStatus.push('LoginComponent: ' + e); }

  try {
    var MW = Java.use('com.ali.user.mobile.impl.MTOPWrapper');
    var ms = MW.class.getDeclaredMethods();
    for (var i = 0; i < ms.length; i++) {
      if (String(ms[i].getName()) !== 'buildMtopRequest') continue;
      var sig = String(ms[i].toString());
      try {
        MW.buildMtopRequest.overloads.forEach(function (ov) {
          ov.implementation = function () {
            var ret = ov.apply(this, arguments);
            try {
              var d = {
                api: jstr(ret && ret.getApiName ? ret.getApiName() : ''),
                version: jstr(ret && ret.getVersion ? ret.getVersion() : ''),
                data: jstr(ret && ret.getData ? ret.getData() : '')
              };
              C.mtopRequests.push(d);
              push('buildMtopRequest', d);
            } catch (e) { }
            return ret;
          };
        });
        C.hookStatus.push('MTOPWrapper.buildMtopRequest: ok ' + sig);
      } catch (e) { C.hookStatus.push('MTOPWrapper.buildMtopRequest: ' + e); }
    }
  } catch (e) { C.hookStatus.push('MTOPWrapper: ' + e); }
}

function installMtopHooks() {
  try {
    var IPB = Java.use('mtopsdk.mtop.protocol.builder.impl.InnerProtocolParamBuilderImpl');
    IPB.buildParams.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var out = ov.apply(this, arguments);
        try {
          var p = mapToObject(out);
          C.params = p;
          ['umt','appKey','ttid','utdid','deviceId','sid','x-app-ver'].forEach(function (k) {
            if (p[k]) C.device[k] = p[k];
          });
          var heads = {};
          ['x-sign','x-mini-wua','x-sgext','x-umt','x-gst','x-utdid','x-devid','x-sid',
           'sign','t','appKey','api','v','data','umt'].forEach(function (k) {
            if (p[k] !== undefined && p[k] !== null && p[k] !== '') heads[k] = p[k];
          });
          C.signHeaders = heads;
          push('buildParams', { params: p, heads: heads });
          try {
            var w4j = arguments[0];
            var maps = {};
            ['i','m'].forEach(function (fld) {
              try { maps[fld] = mapToObject(fieldObj(w4j, fld)); } catch (e) { }
            });
            C.w4jMaps = maps;
          } catch (e) { }
        } catch (e) { push('hookError', { where: 'buildParams', error: String(e) }); }
        return out;
      };
    });
    C.hookStatus.push('buildParams: ok');
  } catch (e) { C.hookStatus.push('buildParams: ' + e); }
}

function installSignHooks() {
  try {
    var JC = Java.use('com.taobao.wireless.security.adapter.JNICLibrary');
    JC.doCommandNative.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var cmd = arguments[0];
        var ret = ov.apply(this, arguments);
        try {
          if (cmd === 70102 || cmd === 20102) {
            var result = ret && typeof ret.keySet === 'function' ? mapToObject(ret) : jstr(ret);
            push('doCommandNative', { cmd: cmd, args: dumpArray(arguments[1]), result: result });
          }
        } catch (e) { }
        return ret;
      };
    });
    C.hookStatus.push('doCommandNative: ok');
  } catch (e) { C.hookStatus.push('doCommandNative: ' + e); }
}

function makeCallback() {
  var RP = Java.use('com.ali.user.mobile.rpc.RpcResponse');
  var CB = Java.registerClass({
    name: 'com.taobao.search.frida.LoginCb' + Date.now(),
    implements: [Java.use('com.ali.user.mobile.callback.RpcRequestCallback')],
    methods: {
      onError: [{
        returnType: 'void',
        argumentTypes: [RP.class],
        implementation: function (r) {
          push('onError', { code: field(r, 'code'), msg: jstr(r), data: jstr(r) });
        }
      }],
      onSuccess: [{
        returnType: 'void',
        argumentTypes: [RP.class],
        implementation: function (r) {
          push('onSuccess', { code: field(r, 'code'), msg: jstr(r), data: jstr(r) });
        }
      }]
    }
  });
  return CB.$new();
}

function newParam(phone, code, sid) {
  var P = Java.use('com.ali.user.mobile.model.LoginBaseParam').$new();
  P.loginId = phone;
  P.countryCode = '86';
  P.phoneCode = '86';
  P.sdkTraceId = 'sms_' + Date.now();
  P.site = 0;
  P.hid = 0;
  P.ext = Java.use('java.util.HashMap').$new();
  P.source = 'taobao';
  P.scene = 'login';
  P.tokenType = 'Login';
  if (code !== null && code !== undefined) P.smsCode = code;
  if (sid !== null && sid !== undefined) P.smsSid = sid;
  return P;
}

rpc.exports = {
  dump: function () {
    return JSON.stringify({
      hookStatus: C.hookStatus,
      device: C.device,
      params: C.params,
      w4jMaps: C.w4jMaps,
      signHeaders: C.signHeaders,
      rpcRequests: C.rpcRequests,
      mtopRequests: C.mtopRequests,
      events: C.events
    });
  },
  probe: function () {
    try {
      var out = [];
      Java.perform(function () {
        var LC = Java.use('com.ali.user.mobile.data.LoginComponent');
        var ms = LC.class.getDeclaredMethods();
        for (var i = 0; i < ms.length; i++) out.push(String(ms[i].toString()));
        try {
          var p = newParam('15900000000', null, null);
          var req = LC.getInstance().buildSendSmsByLoginRequest(p, false);
          out.push('BUILT=' + JSON.stringify(dumpRpcRequest(req)));
          out.push('HOOK_CAPTURED=' + C.rpcRequests.length);
          var fs = req.getClass().getDeclaredFields();
          var fn = [];
          for (var k = 0; k < fs.length; k++) fn.push(String(fs[k].getName()));
          out.push('FIELDS=' + fn.join(','));
          try {
            var pf = req.getClass().getDeclaredField('paramNames'); pf.setAccessible(true);
            var pl = pf.get(req);
            out.push('PARAMNAMES=' + jstr(pl) + ' SIZE=' + (pl.size ? pl.size() : 'nosize'));
          } catch (e) { out.push('PARAMNAMES_ERR=' + String(e)); }
        } catch (e) { out.push('BUILD_ERR=' + String(e)); }
      });
      return JSON.stringify(out);
    } catch (e) { return 'ERROR: ' + String(e); }
  },
  sendSms: function (phone) {
    try {
      Java.perform(function () {
        Java.use('com.ali.user.mobile.data.LoginComponent')
          .getInstance().sendSmsByLogin(newParam(phone, null, null), null);
      });
      return 'SEND_SMS_INVOKED';
    } catch (e) { return 'ERROR: ' + String(e); }
  },
  smsLogin: function (phone, code, sid) {
    try {
      Java.perform(function () {
        Java.use('com.ali.user.mobile.data.LoginComponent')
          .getInstance().smsLogin(newParam(phone, code, sid), null);
      });
      return 'SMS_LOGIN_INVOKED';
    } catch (e) { return 'ERROR: ' + String(e); }
  }
};

Java.perform(function () {
  installLoginHooks();
  installMtopHooks();
  installSignHooks();
  console.log('[LOGIN_CHAIN] hooks installed: ' + JSON.stringify(C.hookStatus));
});
