/* Observe user-driven login. No request/response mutations; no credential values leave JS. */
'use strict';
function emit(kind, data) { send({kind: kind, time: Date.now(), data: data}); }
function symbol(value) {
  var s = String(value === undefined || value === null ? '' : value);
  return /^[A-Za-z_][A-Za-z0-9_.-]{0,159}$/.test(s) && !/\d{7}/.test(s) ? s : '<redacted>';
}
function code(value) {
  var s = String(value === undefined || value === null ? '' : value);
  return /^(?:\d{1,5}|[A-Z_]{1,80})$/.test(s) ? s : '<redacted>';
}
function shape(value, depth) {
  if (value === null) return 'null';
  if (depth > 8) return '<depth-limit>';
  if (Array.isArray(value)) return {type: 'array', count: value.length,
    examples: value.slice(0, 2).map(function (v) { return shape(v, depth + 1); })};
  if (typeof value === 'object') {
    var out = {};
    Object.keys(value).slice(0, 100).forEach(function (key) {
      out[symbol(key)] = shape(value[key], depth + 1);
    });
    return out;
  }
  return typeof value;
}
function sessionState() {
  return {sessionValid: !!Java.use('com.taobao.login4android.api.Login').checkSessionValid()};
}
var callSequence = 0;
var threadCalls = {};
var tracedMethods = {};
function stackFrames() {
  var frames = Java.use('java.lang.Thread').currentThread().getStackTrace();
  var out = [];
  for (var i = 0; i < frames.length && out.length < 48; i++) {
    out.push({className: String(frames[i].getClassName()),
      method: String(frames[i].getMethodName()), line: frames[i].getLineNumber()});
  }
  return out;
}
function traceMethods(className, pattern) {
  try {
    var klass = Java.use(className);
    var declared = klass.class.getDeclaredMethods();
    var names = {};
    for (var i = 0; i < declared.length; i++) {
      var name = String(declared[i].getName());
      if (pattern.test(name)) names[name] = true;
    }
    Object.keys(names).forEach(function (name) {
      klass[name].overloads.forEach(function (method) {
        var signature = className + '.' + name + '(' + method.argumentTypes.map(function (t) {
          return t.className;
        }).join(',') + '):' + method.returnType.className;
        if (tracedMethods[signature]) return;
        tracedMethods[signature] = true;
        method.implementation = function () {
          var tid = String(Java.use('java.lang.Thread').currentThread().getId());
          var active = threadCalls[tid] || (threadCalls[tid] = []);
          var id = ++callSequence;
          var start = Date.now();
          var parent = active.length ? active[active.length - 1] : null;
          active.push(id);
          if (name === 'remoteBusiness') {
            for (var a = 0; a < method.argumentTypes.length; a++) {
              if (/Callback/.test(method.argumentTypes[a].className)) {
                try {
                  if (arguments[a] !== null) traceMethods(arguments[a].$className,
                    /^(onSuccess|onError|onSystemError|onFail|onFailure|onResult)$/);
                } catch (_) {}
              }
            }
          }
          try {
            emit('call_enter', {id: id, parentId: parent, threadId: tid,
              signature: signature, stack: stackFrames()});
          } catch (_) {}
          try {
            var result = method.apply(this, arguments);
            try { emit('call_exit', {id: id, threadId: tid, elapsedMs: Date.now() - start}); } catch (_) {}
            return result;
          } catch (e) {
            var exceptionType = 'unknown';
            try { exceptionType = symbol(e.$className || 'JavaException'); } catch (_) {}
            try { emit('call_throw', {id: id, threadId: tid,
              elapsedMs: Date.now() - start, exceptionType: exceptionType}); } catch (_) {}
            throw e;
          } finally {
            active.pop();
            if (!active.length) delete threadCalls[tid];
          }
        };
        emit('trace_installed', {className: className, method: name, signature: signature});
      });
    });
  } catch (_) { emit('trace_unavailable', {className: className}); }
}
Java.perform(function () {
  var Response = Java.use('mtopsdk.mtop.domain.MtopResponse');
  var bytes = Response.setBytedata.overload('[B');
  bytes.implementation = function (value) {
    try {
      var parsed = JSON.parse(String(Java.use('java.lang.String').$new(value, 'UTF-8')));
      if (/login|register|havana/i.test(parsed.api || '')) {
        var data = parsed.data || {};
        emit('gateway', {api: symbol(parsed.api), version: code(parsed.v),
          retCodes: (Array.isArray(parsed.ret) ? parsed.ret : []).map(function (v) {
            return code(String(v).split('::')[0]);
          }), businessCode: code(data.code), actionType: code(data.actionType),
          schema: shape(parsed, 0)});
      }
    } catch (_) {}
    return bytes.call(this, value);
  };
  var Component = Java.use('com.ali.user.mobile.data.LoginComponent');
  ['buildSendSmsByLoginRequest', 'buildSmsLoginRequest'].forEach(function (name) {
    try {
      Component[name].overloads.forEach(function (method, index) {
        method.implementation = function () {
          var summary = {method: name, overload: index, fields: {}};
          var param = arguments[0];
          ['countryCode', 'phoneCode', 'loginId', 'smsSid', 'smsCode'].forEach(function (key) {
            try {
              var value = param[key].value;
              summary.fields[key] = value === null || String(value) === '' ? 'absent' : 'present';
              if (key === 'countryCode' && /^[A-Z]{2}$/.test(String(value))) summary.countryCode = String(value);
              if (key === 'phoneCode' && /^\d{1,4}$/.test(String(value))) summary.phoneCode = String(value);
            } catch (_) { summary.fields[key] = 'unavailable'; }
          });
          try { summary.stack = stackFrames(); emit('request_stage', summary); } catch (_) {}
          return method.apply(this, arguments);
        };
      });
    } catch (_) { emit('hook_unavailable', {method: name}); }
  });
  var Activity = Java.use('android.app.Activity');
  var resume = Activity.onResume.overload();
  resume.implementation = function () {
    var result = resume.call(this);
    try { emit('activity_resumed', {activity: symbol(this.getClass().getName())}); } catch (_) {}
    return result;
  };
  traceMethods('com.ali.user.mobile.data.LoginComponent', /^(sendSmsByLogin|sendSmsByLoginWithNick|smsLogin|smsLoginWithNick)$/);
  traceMethods('com.ali.user.mobile.impl.MtopRpcServiceImpl', /^(remoteBusiness|post|registerSessionInfo)$/);
  traceMethods('com.ali.user.mobile.impl.MTOPWrapper', /^(remoteBusiness|post)$/);
  traceMethods('com.ali.user.mobile.login.LoginApi', /sms|login|send/i);
  ['UserMobileLoginPresenter', 'UserLoginPresenter', 'BaseLoginPresenter', 'RecommendLoginPresenter'].forEach(function (name) {
    traceMethods('com.ali.user.mobile.login.presenter.' + name,
      /send|sms|login|success|error|fail|code|flow/i);
  });
  emit('ready', sessionState());
});
rpc.exports.status = function () {
  return new Promise(function (resolve) {
    Java.perform(function () {
      try { resolve(sessionState()); } catch (_) { resolve({stateUnavailable: true}); }
    });
  });
};
