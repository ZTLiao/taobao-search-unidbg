#!/usr/bin/env python3
"""Read public image-search entry pages; save reproducible, credential-free evidence."""
import argparse
import concurrent.futures
import hashlib
import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    'taobao_home': 'https://www.taobao.com/',
    'taobao_image_entry': 'https://h5.m.taobao.com/tusou/index.html?pssource=sy',
    'taobao_pc_image': 'https://s.taobao.com/search?tab=imgsearch',
    'pc_search_bundle': 'https://g.alicdn.com/main-search/pc-search-2024/1.8.63/js/main.js',
    'pc_search_suggest': 'https://g.alicdn.com/main-search/new-search-suggest/2.14.8/bundle.js',
    'onebound_image_docs': 'https://www.onebound.cn/taobao/item_search_img/',
    'onebound_upload_docs': 'https://www.onebound.cn/taobao/upload_img/',
    'taobao_open': 'https://open.taobao.com/',
    'onebound_open_docs': 'https://open.onebound.cn/help/api/taobao.item_search_img.html',
    'onebound_tglobal_image': 'https://open.onebound.cn/help/api/tglobal.item_search_img.html',
    'onebound_tglobal_upload': 'https://open.onebound.cn/help/api/tglobal.upload_img.html',
    'aliyun_image_search': 'https://help.aliyun.com/zh/image-search/',
    'aliyun_overview': 'https://help.aliyun.com/zh/image-search/getting-started/overview',
}


def extract_pc_evidence(output):
    """Record source contexts, not inferred endpoint availability; offsets are characters."""
    markers = {
        'pc_search_bundle': (
            'm:"pc_picture_search"', 'appId:"46006"', 'strimg:(0,cX.Fk)',
            'function eR(eo)', 'window.securitySDK.sign({pageFrom:',
            'void 0:tM.itemsArray', 'START_IMG_SEARCH_OUTSIDE',
        ),
        'pc_search_suggest': (
            'imgSearchJumpDataMode:"postMessage"', 'f.postMessage({img:',
            'ImageSpaceUploader({appkey:', 'image-search-upload-button',
        ),
    }
    evidence = {'warning': 'Static public source only; not proof of successful image search.', 'sources': []}
    for name, terms in markers.items():
        path = output / (name + '.html')
        if not path.exists():
            continue
        text = path.read_text(encoding='utf-8')
        contexts = []
        for term in terms:
            positions = list(re.finditer(re.escape(term), text))[:3]
            contexts.append({'marker': term, 'found': bool(positions), 'matches': [
                {'charOffset': match.start(),
                 'context': text[max(0, match.start() - 300):match.end() + 1600]}
                for match in positions]})
        evidence['sources'].append({'file': path.name, 'contexts': contexts})
    (output / 'pc-evidence.json').write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding='utf-8')


def inspect_page(name, url, output, direct):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({})) if direct else urllib.request.build_opener()
    request = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0', 'Accept': 'text/html,application/json'})
    result = {'name': name, 'requestedUrl': url, 'observedAt': datetime.now(timezone.utc).isoformat()}
    try:
        try:
            response = opener.open(request, timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            body = response.read(12 * 1024 * 1024 + 1)
            if len(body) > 12 * 1024 * 1024:
                raise ValueError('public page exceeds 12 MiB limit')
            charset = response.headers.get_content_charset() or 'utf-8'
            text = body.decode(charset, errors='replace')
            result.update(status=response.status, finalUrl=response.url,
                          contentType=response.headers.get('Content-Type'),
                          bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
        (output / (name + '.html')).write_text(text, encoding='utf-8')
        title = re.search(r'<title[^>]*>(.*?)</title>', text, re.I | re.S)
        result['title'] = re.sub(r'\s+', ' ', title.group(1)).strip() if title else None
        result['scripts'] = list(dict.fromkeys(re.findall(r'<script[^>]+src=["\']([^"\']+)', text, re.I)))[:60]
        result['signals'] = [term for term in (
            'item_search_img', 'upload_img', 'imgSearch', 'imgsearch', 'imagesearch',
            'tusou', 'pailitao', 'imageId', 'imgid', 'imgfile', '图像搜索', '以图搜图',
            '图片搜索', '登录', 'App', 'app', '淘宝') if term in text]
        result['apiNames'] = sorted(set(re.findall(r'mtop\.[A-Za-z0-9_.]+', text)))[:60]
    except Exception as error:
        result['error'] = '%s: %s' % (type(error).__name__, error)
    return result


def inspect_watchcat(query, output, direct):
    digest = hashlib.md5(('66_30.4' + query + '1').encode('utf-8')).hexdigest()
    url = 'https://cdn-watchcat.s.taobao.com/watchcat-z-66/' + digest + '.json'
    name = 'watchcat_' + digest
    result = inspect_page(name, url, output, direct)
    result['query'] = query
    if result.get('status') == 200:
        try:
            data = json.loads((output / (name + '.html')).read_text(encoding='utf-8'))
            items = data.get('itemsArray') or []
            result['itemCount'] = len(items)
            result['topTitles'] = [item.get('title') or item.get('short_title') for item in items[:2]]
            result['warning'] = 'Static text fallback; not evidence of image matching or live price.'
        except (ValueError, AttributeError) as error:
            result['parseError'] = str(error)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', action='store_true', help='Ignore proxy env for this probe only')
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--check-watchcat', action='store_true', help='Recheck three public text fallback samples')
    parser.add_argument('--analyze-only', action='store_true', help='Extract PC source evidence from --output-dir without network')
    parser.add_argument('--targets-file', type=Path, help='JSON name-to-public-URL map instead of built-in targets')
    args = parser.parse_args()
    if args.analyze_only and not args.output_dir:
        parser.error('--analyze-only requires --output-dir')
    output = args.output_dir or ROOT / 'target/image-routes' / datetime.now().strftime('%Y%m%d-%H%M%S')
    output.mkdir(parents=True, exist_ok=True)
    if args.analyze_only:
        extract_pc_evidence(output)
        print('Evidence: ' + str(output / 'pc-evidence.json'))
        return
    targets = json.loads(args.targets_file.read_text(encoding='utf-8')) if args.targets_file else TARGETS
    if not isinstance(targets, dict) or not all(
            isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_-]+', name)
            and isinstance(url, str) and url.startswith(('https://', 'http://'))
            for name, url in targets.items()):
        parser.error('--targets-file must map safe file names to HTTP(S) URLs')
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(inspect_page, name, url, output, args.direct) for name, url in targets.items()]
        if args.check_watchcat:
            futures.extend(pool.submit(inspect_watchcat, query, output, args.direct)
                           for query in ('iphone18', '连衣裙', '白色运动鞋'))
        results = [future.result() for future in futures]
    (output / 'summary.json').write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')
    extract_pc_evidence(output)
    for result in results:
        print(json.dumps({key: value for key, value in result.items() if key not in ('scripts', 'apiNames')}, ensure_ascii=False))
    print('Evidence: ' + str(output))


if __name__ == '__main__':
    main()
