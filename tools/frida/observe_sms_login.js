/* Observe normal UI actions; never submits a code or changes a server response. */
function event(kind, data) { send({kind:kind, time:Date.now(), data:data}); }
Java.perform(function() {
  var Response = Java.use('mtopsdk.mtop.domain.MtopResponse');
  var bytes = Response.setBytedata.overload('[B');
  bytes.implementation = function(value) {
    try {
      var raw = String(Java.use('java.lang.String').$new(value, 'UTF-8'));
      var parsed = JSON.parse(raw);
      if (/login|register|havana/i.test(parsed.api || '')) event('gateway', parsed);
    } catch(e) {}
    return bytes.call(this, value);
  };
  var Component = Java.use('com.ali.user.mobile.data.LoginComponent');
  ['buildSendSmsByLoginRequest','buildSmsLoginRequest'].forEach(function(name) {
    try {
      Component[name].overloads.forEach(function(method) {
        method.implementation = function() {
          var p=arguments[0], summary={method:name};
          ['countryCode','phoneCode','loginId','smsSid'].forEach(function(k) {
            try { summary[k]=String(p[k].value); } catch(e) {}
          });
          try { summary.smsCodePresent=!!String(p.smsCode.value || ''); } catch(e) {}
          event('requestParam', summary);
          return method.apply(this,arguments);
        };
      });
    } catch(e) { event('hookUnavailable',{method:name,error:String(e)}); }
  });
  event('ready', {sessionValid:Java.use('com.taobao.login4android.api.Login').checkSessionValid()});
});
rpc.exports.status = function() {
  return new Promise(function(resolve) {
    Java.perform(function() { resolve({sessionValid:Java.use('com.taobao.login4android.api.Login').checkSessionValid()}); });
  });
};
