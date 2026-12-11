/*
 * AVD 运行期设备画像覆盖：把模拟器内 App 可见的 Build / SystemProperties
 * 改为 Google Pixel 2（walleye）/ Android 8.1.0 / OPM1.171019.011。
 *
 * 仅由 tools/frida_emulator_probe.py 拼到 rpc_sign_bundle.js 后面加载，
 * 不进入真机 RPC 桥接脚本，避免污染真机采集。
 *
 * 边界：这只是把模拟器可见的静态设备字段改对，不能产出真机 UVM 运行态，
 * 也不会改变 x-sgext / x-umt 的 native 生成结果。
 */
'use strict';

(function () {
  var P = {
    brand: 'google',
    manufacturer: 'Google',
    model: 'Pixel 2',
    device: 'walleye',
    product: 'walleye',
    name: 'walleye',
    board: 'walleye',
    hardware: 'walleye',
    fingerprint: 'google/walleye/walleye:8.1.0/OPM1.171019.011/4448085:user/release-keys',
    id: 'OPM1.171019.011',
    display: 'OPM1.171019.011',
    type: 'user',
    tags: 'release-keys',
    user: 'android-build',
    host: 'wpdu8.hot.corp.google.com',
    bootloader: 'mw8998-002.0066.00',
    radio: 'g8998-00164-1710262031',
    serial: '1A071FDEE000AB',
    release: '8.1.0',
    incremental: '4448085',
    codename: 'REL',
    securityPatch: '2017-12-05',
    sdk: 27,
    previewSdk: 0
  };

  // 覆盖 AVD 的 sdk_gphone / Android 35 关键属性；未列出的键一律透传原值。
  var PROPS = {
    'ro.product.brand': P.brand,
    'ro.product.manufacturer': P.manufacturer,
    'ro.product.model': P.model,
    'ro.product.device': P.device,
    'ro.product.name': P.name,
    'ro.product.board': P.board,
    'ro.product.locale': 'en-US',
    'ro.product.first_api_level': '26',
    'ro.hardware': P.hardware,
    'ro.hardware.chipname': 'qcom',
    'ro.build.id': P.id,
    'ro.build.display.id': P.display,
    'ro.build.type': P.type,
    'ro.build.tags': P.tags,
    'ro.build.user': P.user,
    'ro.build.host': P.host,
    'ro.build.fingerprint': P.fingerprint,
    'ro.build.description': 'walleye-user 8.1.0 OPM1.171019.011 4448085 release-keys',
    'ro.build.characteristics': 'nosdcard',
    'ro.build.version.release': P.release,
    'ro.build.version.sdk': String(P.sdk),
    'ro.build.version.preview_sdk': String(P.previewSdk),
    'ro.build.version.codename': P.codename,
    'ro.build.version.all_codenames': P.codename,
    'ro.build.version.incremental': P.incremental,
    'ro.build.version.security_patch': P.securityPatch,
    'ro.build.expect.bootloader': P.bootloader,
    'ro.build.expect.baseband': P.radio,
    'ro.serialno': P.serial,
    'ro.boot.serialno': P.serial,
    'ro.telephony.default_network': '10',
    'ro.treble.enabled': 'true',
    'ro.sf.lcd_density': '420',
    'gsm.version.baseband': P.radio
  };

  var INT_PROPS = {
    'ro.build.version.sdk': P.sdk,
    'ro.build.version.preview_sdk': P.previewSdk,
    'ro.product.first_api_level': 26
  };

  function apply() {
    Java.perform(function () {
      // Build 静态字段：部分字段在旧 ART 上是 final，赋值失败时逐项跳过。
      function setField(cls, name, value) {
        try {
          cls[name].value = value;
        } catch (e) {
          console.log('[device-profile] skip field ' + name + ': ' + e);
        }
      }
      try {
        var Build = Java.use('android.os.Build');
        setField(Build, 'BRAND', P.brand);
        setField(Build, 'MANUFACTURER', P.manufacturer);
        setField(Build, 'MODEL', P.model);
        setField(Build, 'DEVICE', P.device);
        setField(Build, 'PRODUCT', P.product);
        setField(Build, 'BOARD', P.board);
        setField(Build, 'HARDWARE', P.hardware);
        setField(Build, 'FINGERPRINT', P.fingerprint);
        setField(Build, 'ID', P.id);
        setField(Build, 'DISPLAY', P.display);
        setField(Build, 'TYPE', P.type);
        setField(Build, 'TAGS', P.tags);
        setField(Build, 'USER', P.user);
        setField(Build, 'HOST', P.host);
        setField(Build, 'BOOTLOADER', P.bootloader);
        setField(Build, 'RADIO', P.radio);
        setField(Build, 'SERIAL', P.serial);
        try {
          Build.SUPPORTED_ABIS.value = Java.array('java.lang.String',
            ['arm64-v8a', 'armeabi-v7a', 'armeabi']);
        } catch (e) {
          console.log('[device-profile] skip SUPPORTED_ABIS: ' + e);
        }
        try {
          Build.getRadioVersion.implementation = function () { return P.radio; };
        } catch (e) {
          console.log('[device-profile] skip getRadioVersion: ' + e);
        }
      } catch (e) {
        console.log('[device-profile] Build hook failed: ' + e);
      }

      try {
        var V = Java.use('android.os.Build$VERSION');
        setField(V, 'RELEASE', P.release);
        setField(V, 'INCREMENTAL', P.incremental);
        setField(V, 'CODENAME', P.codename);
        setField(V, 'SDK', String(P.sdk));
        setField(V, 'SDK_INT', P.sdk);
        setField(V, 'PREVIEW_SDK_INT', P.previewSdk);
        setField(V, 'SECURITY_PATCH', P.securityPatch);
        setField(V, 'BASE_OS', '');
      } catch (e) {
        console.log('[device-profile] Build$VERSION hook failed: ' + e);
      }

      try {
        var SP = Java.use('android.os.SystemProperties');
        SP.get.overload('java.lang.String').implementation = function (key) {
          var v = PROPS[key];
          return v === undefined ? this.get(key) : v;
        };
        SP.get.overload('java.lang.String', 'java.lang.String').implementation = function (key, def) {
          var v = PROPS[key];
          return v === undefined ? this.get(key, def) : v;
        };
        SP.getInt.overload('java.lang.String', 'int').implementation = function (key, def) {
          var v = INT_PROPS[key];
          return v === undefined ? this.getInt(key, def) : v;
        };
        console.log('[device-profile] applied Pixel 2 / 8.1.0 / OPM1.171019.011');
      } catch (e) {
        console.log('[device-profile] SystemProperties hook failed: ' + e);
      }
    });
  }

  apply();
  // spawn 早期 android.os.Build 可能尚未初始化，补一次延时重试。
  setTimeout(apply, 800);
})();
