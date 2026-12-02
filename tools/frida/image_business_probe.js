/* Call the decompiled image business chain, preserving the installed App's state. */
'use strict';

var activeImageJob = null;
var imageListenerClass = null;
var imageHooksInstalled = false;

function imageEvent(kind, detail) {
  var job = activeImageJob;
  if (job !== null && job.events.length < 80) {
    job.events.push({kind: kind, elapsedMs: Date.now() - job.started, detail: detail});
  }
}

function text(value) { return value === null || value === undefined ? null : String(value); }

function responseValue(resp) {
  var out = {};
  if (resp === null) return out;
  try { out.retCode = text(resp.getRetCode()); } catch (_) {}
  try { out.retMsg = text(resp.getRetMsg()); } catch (_) {}
  try { out.httpStatus = resp.getResponseCode(); } catch (_) {}
  try { out.data = JSON.parse(text(resp.getDataJsonObject().toString())); } catch (_) {}
  return out;
}

function installImageHooks() {
  if (imageHooksInstalled) return;
  var Util = Java.use('com.etao.feimagesearch.util.ImageSearchMtopUtil');
  var j = Util.j.overload('java.lang.String', 'java.lang.String', 'java.lang.String',
    'java.util.Map', 'com.etao.feimagesearch.util.ImageSearchMtopUtil$a');
  j.implementation = function (appId, api, version, params, listener) {
    if (activeImageJob !== null) {
      try {
        var snapshot = JSON.parse(String(Java.use('com.alibaba.fastjson.JSON')
          .toJSONString.overload('java.lang.Object').call(Java.use('com.alibaba.fastjson.JSON'), params)));
        if (snapshot.strimg) {
          snapshot.strimgLength = snapshot.strimg.length;
          delete snapshot.strimg;
        }
        delete snapshot.utd_id;
        activeImageJob.request = {api: text(api), version: text(version),
          appId: appId === null ? text(Java.use('tb.lg4').H1(text(params.get('pssource')))) : text(appId),
          params: snapshot};
      } catch (e) { activeImageJob.captureError = String(e); }
    }
    return j.call(this, appId, api, version, params, listener);
  };
  // The business failure callback discards MtopResponse; copy scalar/JSON values first.
  var AsyncListener = Java.use('com.etao.feimagesearch.util.ImageSearchMtopUtil$asyncImageSearch$mtopBusiness$1');
  ['onError', 'onSystemError'].forEach(function (name) {
    var method = AsyncListener[name].overload('int', 'mtopsdk.mtop.domain.MtopResponse', 'java.lang.Object');
    method.implementation = function (code, resp, ctx) {
      try {
        var listener = this['$listener'].value;
        if (activeImageJob !== null && listener !== null &&
            listener.$className === imageListenerClass.$className) {
          var owned = Java.cast(listener, imageListenerClass);
          if (String(owned.jobId.value) === activeImageJob.id) activeImageJob.response = responseValue(resp);
        }
      } catch (_) {}
      return method.call(this, code, resp, ctx);
    };
  });
  // Observe raw bytes without calling parsing getters from a parsing hook.
  // getRetCode/getDataJsonObject call parseJsonByte, so hooking those together recurses.
  var Response = Java.use('mtopsdk.mtop.domain.MtopResponse');
  var setBytes = Response.setBytedata.overload('[B');
  setBytes.implementation = function (bytes) {
    var result = setBytes.call(this, bytes);
    var job = activeImageJob;
    if (job !== null && bytes !== null) {
      try {
        var raw = String(Java.use('java.lang.String').$new(bytes, 'UTF-8'));
        var parsed = JSON.parse(raw);
        var api = text(parsed.api) || text(this.getApi());
        if (api && api.toLowerCase().indexOf('pailitao') >= 0 && job.gatewayResponses.length < 10) {
          job.gatewayResponses.push({api: api, ret: parsed.ret, data: parsed.data});
          // Middleware may withhold the business callback while opening a login page.
          if (Array.isArray(parsed.ret) && parsed.ret.length &&
              String(parsed.ret[0]).split('::')[0] !== 'SUCCESS' && !job.gatewayFinishScheduled) {
            job.gatewayFinishScheduled = true;
            setTimeout(function () {
              if (activeImageJob === job) { job.outcome = 'gateway_rejected'; job.finish(); }
            }, 500);
          }
        }
      } catch (_) {}
    }
    return result;
  };
  var Business = Java.use('com.taobao.tao.remotebusiness.MtopBusiness');
  var start = Business.startRequest.overload('int', 'java.lang.Class');
  start.implementation = function (requestType, resultClass) {
    try {
      var req = this.request.value;
      if (activeImageJob !== null && String(req.getApiName()).toLowerCase().indexOf('pailitao') >= 0) {
        imageEvent('startRequest', {api: text(req.getApiName()),
          needSession: req.isNeedSession(), needEcode: req.isNeedEcode()});
      }
    } catch (e) { imageEvent('startRequestObservationError', String(e)); }
    return start.call(this, requestType, resultClass);
  };
  imageHooksInstalled = true;
}

function getImageListener() {
  if (imageListenerClass !== null) return imageListenerClass;
  imageListenerClass = Java.registerClass({
    name: 'com.taobao.search.research.ImageListener' + Date.now(),
    implements: [Java.use('com.etao.feimagesearch.util.ImageSearchMtopUtil$a')],
    fields: {jobId: 'java.lang.String'},
    methods: {
      a: function (resp, trace, code, json) {
        var job = activeImageJob;
        if (job === null || String(this.jobId.value) !== job.id) return;
        job.response = responseValue(resp);
        try { job.result = JSON.parse(String(json.toJSONString())); } catch (_) {}
        job.callback = 'success';
        job.finish();
      },
      b: function (trace, code, httpCode, message) {
        var job = activeImageJob;
        if (job === null || String(this.jobId.value) !== job.id) return;
        job.callback = 'failure';
        job.businessCode = text(code);
        job.message = text(message);
        job.finish();
      }
    }
  });
  return imageListenerClass;
}

rpc.exports = {
  status: function () {
    return new Promise(function (resolve) {
      Java.perform(function () {
        try {
          var app = Java.use('android.app.ActivityThread').currentApplication();
          var info = app.getPackageManager().getPackageInfo(app.getPackageName(), 0);
          var Util = Java.use('com.etao.feimagesearch.util.ImageSearchMtopUtil');
          var sessionValid = null;
          try { sessionValid = Java.use('com.taobao.login4android.api.Login').checkSessionValid(); } catch (_) {}
          resolve({ready: true, package: String(app.getPackageName()),
            appVersion: String(info.versionName.value),
            api: text(Java.use('tb.lg4').F1()),
            version: text(Java.use('tb.lg4').G1()),
            appIdForSy: text(Java.use('tb.lg4').H1('sy')),
            sessionValid: sessionValid,
            chain: 'tb.pft.c -> ImageSearchMtopUtil.h/g/j -> tb.u7j.a',
            busy: activeImageJob !== null});
        } catch (e) { resolve({ready: false, error: String(e)}); }
      });
    });
  },
  imageSearch: function (payload) {
    return new Promise(function (resolve) {
      if (activeImageJob !== null) { resolve({error: 'image search already in progress'}); return; }
      var job = {id: String(Date.now()), started: Date.now(), callback: null, request: null,
        response: null, gatewayResponses: [], events: []};
      var timer = setTimeout(function () {
        job.error = 'APP_CALLBACK_TIMEOUT';
        job.outcome = 'callback_timeout';
        job.finish();
      }, Math.max(1000, Math.min(Number(payload.timeoutMs || 35000), 120000)));
      job.finish = function () {
        if (activeImageJob !== job) return;
        clearTimeout(timer);
        activeImageJob = null;
        job.elapsedMs = Date.now() - job.started;
        job.success = job.callback === 'success' && job.response !== null && job.response.retCode === 'SUCCESS';
        job.outcome = job.success ? 'business_success' : (job.outcome ||
          (job.callback === 'failure' ? 'business_failure' : 'local_error'));
        delete job.gatewayFinishScheduled;
        delete job.finish;
        // Keep Java instances alive until the callback, never serialize them.
        delete job.listener;
        delete job.task;
        resolve(job);
      };
      activeImageJob = job;
      Java.perform(function () {
        try {
          installImageHooks();
          var Listener = getImageListener();
          var listener = Listener.$new();
          listener.jobId.value = job.id;
          job.listener = listener;
          var params = Java.use('java.util.LinkedHashMap').$new();
          var values = payload.params || {pssource: 'sy'};
          Object.keys(values).forEach(function (key) { params.put(key, String(values[key])); });
          var Task = Java.use('tb.pft');
          var task;
          if (payload.imageBase64) {
            var bytes = Java.use('android.util.Base64').decode(String(payload.imageBase64), 0);
            var bitmap = Java.use('android.graphics.BitmapFactory').decodeByteArray(bytes, 0, bytes.length);
            if (bitmap === null) throw new Error('invalid image bytes');
            job.width = bitmap.getWidth(); job.height = bitmap.getHeight();
            task = Task.$new.overload('android.graphics.Bitmap', 'java.util.Map',
              'com.etao.feimagesearch.util.ImageSearchMtopUtil$a').call(Task, bitmap, params, listener);
          } else if (payload.imageUrl) {
            task = Task.$new.overload('java.lang.String', 'android.graphics.RectF',
              'java.lang.String', 'java.util.Map', 'com.etao.feimagesearch.util.ImageSearchMtopUtil$a')
              .call(Task, String(payload.imageUrl), null, null, params, listener);
          } else { throw new Error('imageBase64 or imageUrl is required'); }
          job.task = task;
          task.c();
        } catch (e) { job.error = String(e); job.finish(); }
      });
    });
  }
};
