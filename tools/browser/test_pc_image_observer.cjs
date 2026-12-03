// Offline observer checks: response semantics, pass-through and retained-data hygiene.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class XHR {
  open(method, url) { this.method = method; this.url = url; return 'opened'; }
  send(body) { this.sent = body; return 'sent'; }
  addEventListener(name, callback) { this.callback = callback; }
  finish(data, status = 200) {
    this.status = status;
    this.responseText = typeof data === 'string' ? data : JSON.stringify(data);
    if (this.callback) this.callback();
  }
}
const originalOpen = XHR.prototype.open;
const originalSend = XHR.prototype.send;
const context = { location: { hostname: 's.taobao.com', origin: 'https://s.taobao.com' },
  XMLHttpRequest: XHR, URL, URLSearchParams, window: {} };
const source = fs.readFileSync(__dirname + '/pc_image_observer.js', 'utf8');
vm.runInNewContext(source, context);
const observer = context.window.__pcImageObserver;
const endpoint = 'https://h5api.m.taobao.com/h5/mtop.relationrecommend.wirelessrecommend.recommend/2.0/?sign=SIGN_SECRET';
const params = { m: 'pc_picture_search', strimg: 'INPUT_BASE64', pcSign: 'PC_SIGN_SECRET', page: 1, pageSize: 60 };
const body = new URLSearchParams({ data: JSON.stringify({ appId: '46006', params: JSON.stringify(params) }) }).toString();
function request(data, payload = body) {
  const xhr = new XHR();
  assert.equal(xhr.open('POST', endpoint), 'opened');
  assert.equal(xhr.send(payload), 'sent');
  assert.equal(xhr.sent, payload);
  xhr.finish(data);
  return observer.report().records.at(-1);
}
const rejected = request({ ret: ['RGV587_ERROR::SM::验证'], data: { url: 'https://login.taobao.com/member/login.jhtml?token=LOGIN_SECRET' } });
assert.equal(rejected.outcome, 'no_verified_items');
assert.equal(rejected.loginRedirectPresent, true);
assert.equal(rejected.pcSignPresent, true);
assert.equal(rejected.strimgLength, params.strimg.length);
assert.equal(rejected.endpoint, endpoint.split('?')[0]);
const item = { nid: '12345', title: '测试商品', view_price: '39.90', pic_url: '//img.alicdn.com/a.jpg?token=IMAGE_SECRET',
  detail_url: 'https://item.taobao.com/item.htm?id=12345&token=DETAIL_SECRET' };
const success = request({ ret: ['SUCCESS::调用成功'], data: { itemsArray: [item] } });
assert.equal(success.outcome, 'items_received_needs_visual_review');
assert.equal(success.items[0].id, '12345');
assert.equal(success.items[0].imageUrl, 'https://img.alicdn.com/a.jpg');
assert.equal(success.items[0].detailUrl, 'https://item.taobao.com/item.htm');
assert.equal(request({ ret: ['SUCCESS::调用成功'], data: { itemsArray: [] } }).outcome, 'no_verified_items');
assert.equal(request({ ret: ['FAIL::失败'], data: { itemsArray: [item] } }).outcome, 'no_verified_items');
assert.equal(request('<html>verification</html>').outcome, 'response_unreadable');
const before = observer.report().records.length;
request({ ret: ['SUCCESS'] }, 'data=invalid-json');
request({ ret: ['SUCCESS'] }, new URLSearchParams({ data: JSON.stringify({ appId: 'other' }) }).toString());
assert.equal(observer.report().records.length, before);
const serialized = JSON.stringify(observer.report());
for (const secret of ['SIGN_SECRET', 'INPUT_BASE64', 'PC_SIGN_SECRET', 'LOGIN_SECRET', 'IMAGE_SECRET', 'DETAIL_SECRET']) {
  assert.equal(serialized.includes(secret), false, 'Retained secret: ' + secret);
}
observer.stop();
assert.equal(XHR.prototype.open, originalOpen);
assert.equal(XHR.prototype.send, originalSend);
assert.equal(context.window.__pcImageObserver, undefined);
console.log('PASS: rejection, success, empty/error bodies, pass-through, secret omission, restoration');
