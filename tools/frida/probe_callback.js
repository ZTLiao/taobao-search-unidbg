(function () {
  function jstr(o) {
    if (o === null || o === undefined) return '';
    try { return String(o.toString()); } catch (e) { return '<unprintable>'; }
  }
  Java.perform(function () {
    var names = [
      'com.ali.user.mobile.callback.RpcRequestCallback',
      'com.ali.user.mobile.callback.RpcRequestCallbackWithCode',
      'com.ali.user.mobile.rpc.RpcResponse',
      'com.ali.user.mobile.impl.MTOPWrapper$1'
    ];
    names.forEach(function (n) {
      try {
        var C = Java.use(n);
        var ms = C.class.getDeclaredMethods();
        for (var i = 0; i < ms.length; i++) console.log('METHOD ' + n + ' :: ' + jstr(ms[i].toString()));
        console.log('CLASS_OK ' + n);
      } catch (e) {
        console.log('CLASS_ERR ' + n + ' :: ' + String(e).slice(0, 150));
      }
    });
  });
})();
