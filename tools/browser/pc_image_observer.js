/* Paste in the Taobao search page's DevTools console BEFORE normal image search.
 * Observes XHR for appId=46006. No requests, cookies or signature changes.
 * Export: copy(JSON.stringify(window.__pcImageObserver.report(), null, 2))
 * Stop: window.__pcImageObserver.stop()
 */
(() => {
  if (location.hostname !== 's.taobao.com' && location.hostname !== 'new-s.taobao.com') {
    throw new Error('Open the Taobao PC search page first');
  }
  if (window.__pcImageObserver) return 'already installed';
  const proto = XMLHttpRequest.prototype;
  const originalOpen = proto.open;
  const originalSend = proto.send;
  const requests = new WeakMap();
  const records = [];
  const text = value => value == null ? '' : String(value);
  const allowedUrl = value => {
    try {
      const url = new URL(value, location.origin);
      return url.protocol === 'https:' || url.protocol === 'http:'
        ? url.origin + url.pathname : '';
    } catch (_) { return ''; }
  };
  function observeOpen(method, url) {
    requests.set(this, { method: text(method), url: text(url) });
    return originalOpen.apply(this, arguments);
  }
  function observeSend(body) {
    try {
      const request = requests.get(this);
      if (request && request.url.toLowerCase().includes('/mtop.relationrecommend.wirelessrecommend.recommend/')) {
        const url = new URL(request.url, location.origin);
        const form = typeof body === 'string' ? new URLSearchParams(body) : body;
        const payload = JSON.parse(form?.get?.('data') || url.searchParams.get('data') || '{}');
        if (text(payload.appId) === '46006') {
          const params = typeof payload.params === 'string' ? JSON.parse(payload.params) : payload.params || {};
          const record = {
            observedAt: new Date().toISOString(), endpoint: allowedUrl(request.url),
            method: request.method, appId: text(payload.appId), m: params.m,
            paramKeys: Object.keys(params), strimgLength: text(params.strimg).length,
            strimgHasDataPrefix: /^data:image\//.test(text(params.strimg)),
            pcSignPresent: Boolean(params.pcSign), page: params.page, pageSize: params.pageSize,
            outcome: 'pending'
          };
          records.push(record);
          if (records.length > 20) records.shift();
          this.addEventListener('loadend', () => {
            try {
              record.httpStatus = this.status;
              const response = this.responseType === 'json' ? this.response : JSON.parse(this.responseText);
              record.ret = response.ret;
              record.dataKeys = Object.keys(response.data || {});
              record.loginRedirectPresent = /login\.(?:m\.)?taobao\.com/.test(text(response.data?.url));
              const items = response.data?.itemsArray;
              record.itemCount = Array.isArray(items) ? items.length : 0;
              record.items = Array.isArray(items) ? items.slice(0, 60).map(item => ({
                id: text(item.item_id || item.nid || item.itemId || item.id),
                title: text(item.title || item.raw_title),
                price: text(item.price || item.view_price),
                imageUrl: allowedUrl(item.pic_url || item.picUrl),
                detailUrl: allowedUrl(item.detail_url || item.auctionURL)
              })) : [];
              record.outcome = Array.isArray(response.ret) && response.ret.some(value => /^SUCCESS(?:::|$)/.test(value))
                && record.itemCount > 0 ? 'items_received_needs_visual_review' : 'no_verified_items';
            } catch (error) {
              record.outcome = 'response_unreadable';
              record.error = error.name;
            }
          }, { once: true });
        }
      }
    } catch (_) { /* Observation must not prevent the page's normal request. */ }
    return originalSend.apply(this, arguments);
  }
  proto.open = observeOpen;
  proto.send = observeSend;
  window.__pcImageObserver = {
    report: () => JSON.parse(JSON.stringify({
      schemaVersion: 1, source: 'taobao_pc_ui', records,
      warning: 'No cookies, signatures, input base64 or redirect query strings retained. Visual relevance still needs review.'
    })),
    stop: () => {
      if (proto.open === observeOpen) proto.open = originalOpen;
      if (proto.send === observeSend) proto.send = originalSend;
      delete window.__pcImageObserver;
      return 'stopped';
    }
  };
  return 'installed; use the normal image-search UI, then __pcImageObserver.report()';
})()
