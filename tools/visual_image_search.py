"""Local image-to-image search over a source-labelled product catalog.

Uses only the vision tower of Chinese-CLIP ViT-B/16, no remote code.
Checkpoint: iic/multi-modal_clip-vit-base-patch16_zh (Apache-2.0 model card).
The public watchcat CDN supplies a bounded seed catalog, not live full-site search.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import json
import re
from pathlib import Path
import threading
import warnings
from urllib.parse import urlsplit

import numpy as np
from PIL import Image, ImageOps
import requests
import torch
from torch import nn
import truststore

truststore.inject_into_ssl()

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'target' / 'visual-search'
QUERIES = ['iphone', '苹果手机', '手机', '白色运动鞋', '运动鞋', '连衣裙', '女包',
           '双肩包', '耳机', '手表', '保温杯', '椅子', '台灯', '笔记本电脑', '玩具']


def now():
    return datetime.now(timezone.utc).isoformat()


def taobao_item_id(record):
    """Accept only our direct Taobao snapshot source and its Taobao item links."""
    try:
        source = urlsplit(record.get('sourceUrl', ''))
        product = urlsplit(record.get('auctionURL', ''))
        image = urlsplit(record.get('picUrl', ''))
        if (record.get('source') != 'taobao-watchcat-catalog'
                or source.scheme != 'https' or source.netloc != 'cdn-watchcat.s.taobao.com'
                or not re.fullmatch(r'/watchcat-z-66/[a-f0-9]{32}\.json', source.path)
                or product.scheme not in ('http', 'https') or product.netloc != 'a.m.taobao.com'
                or image.scheme != 'https'
                or image.netloc not in ('img.alicdn.com', 'gw.alicdn.com', 'picasso.alicdn.com')):
            return None
        match = re.fullmatch(r'/i([0-9]+)\.htm', product.path)
        return match.group(1) if match else None
    except (TypeError, ValueError):
        return None


def public_record(record):
    item_id = taobao_item_id(record)
    if item_id is None:
        raise ValueError('商品缺少可核对的淘宝来源或淘宝详情链接')
    clean = {k: v for k, v in record.items() if k != 'raw'}
    clean['itemId'] = item_id
    clean['auctionURL'] = 'https://item.taobao.com/item.htm?id=' + item_id
    clean['marketplace'] = 'taobao'
    return clean


def session():
    client = requests.Session()
    client.trust_env = False
    return client


class Block(nn.Module):
    def __init__(self, width):
        super().__init__()
        self.attn = nn.MultiheadAttention(width, width // 64)
        self.ln_1 = nn.LayerNorm(width)
        from collections import OrderedDict
        self.mlp = nn.Sequential(OrderedDict([
            ('c_fc', nn.Linear(width, width * 4)),
            ('gelu', QuickGELU()),
            ('c_proj', nn.Linear(width * 4, width)),
        ]))
        self.ln_2 = nn.LayerNorm(width)

    def forward(self, x):
        z = self.ln_1(x)
        x = x + self.attn(z, z, z, need_weights=False)[0]
        return x + self.mlp(self.ln_2(x))


class QuickGELU(nn.Module):
    def forward(self, x):
        return x * torch.sigmoid(1.702 * x)


class Vision(nn.Module):
    def __init__(self, config):
        super().__init__()
        w = config['vision_width']
        patch = config['vision_patch_size']
        resolution = config['image_resolution']
        self.conv1 = nn.Conv2d(3, w, patch, stride=patch, bias=False)
        self.class_embedding = nn.Parameter(torch.empty(w))
        self.positional_embedding = nn.Parameter(torch.empty((resolution // patch) ** 2 + 1, w))
        self.ln_pre = nn.LayerNorm(w)
        self.transformer = nn.Module()
        self.transformer.resblocks = nn.Sequential(*[Block(w) for _ in range(config['vision_layers'])])
        self.ln_post = nn.LayerNorm(w)
        self.proj = nn.Parameter(torch.empty(w, config['embed_dim']))

    def forward(self, x):
        x = self.conv1(x).flatten(2).permute(0, 2, 1)
        cls = self.class_embedding[None, None].expand(x.shape[0], 1, -1)
        x = self.ln_pre(torch.cat([cls, x], dim=1) + self.positional_embedding)
        x = self.transformer.resblocks(x.permute(1, 0, 2)).permute(1, 0, 2)
        return nn.functional.normalize(self.ln_post(x[:, 0]) @ self.proj, dim=-1)


def load_model():
    torch.set_num_threads(min(4, torch.get_num_threads()))
    config = json.loads((DATA / 'model' / 'vision_model_config.json').read_text())
    model = Vision(config)
    checkpoint = torch.load(DATA / 'model' / 'pytorch_model.bin', map_location='cpu', weights_only=True)
    state = checkpoint.get('state_dict', checkpoint)
    visual = {k.removeprefix('module.').removeprefix('visual.'): v.float()
              for k, v in state.items() if k.removeprefix('module.').startswith('visual.')}
    model.load_state_dict(visual, strict=True)
    return model.eval()


def tensor(image):
    image = ImageOps.exif_transpose(image).convert('RGB')
    image = ImageOps.fit(image, (224, 224), method=Image.Resampling.BICUBIC)
    pixels = np.asarray(image).astype('float32') / 255
    pixels = (pixels - [0.48145466, 0.4578275, 0.40821073]) / [0.26862954, 0.26130258, 0.27577711]
    return torch.from_numpy(pixels.astype('float32')).permute(2, 0, 1)


def build_catalog():
    DATA.mkdir(parents=True, exist_ok=True)
    (DATA / 'images').mkdir(exist_ok=True)

    def fetch(q):
        url = 'https://cdn-watchcat.s.taobao.com/watchcat-z-66/' + hashlib.md5(('66_30.4' + q + '1').encode()).hexdigest() + '.json'
        try:
            r = session().get(url, timeout=20)
            r.raise_for_status()
            raw = r.json()
            (DATA / ('source-' + hashlib.sha256(q.encode()).hexdigest()[:12] + '.json')).write_text(
                json.dumps({'query': q, 'url': url, 'retrievedAt': now(), 'response': raw}, ensure_ascii=False), encoding='utf-8')
            return q, url, raw.get('itemsArray', [])
        except Exception as error:
            print('catalog source unavailable', q, str(error), flush=True)
            return q, url, []

    records = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        for q, url, items in pool.map(fetch, QUERIES):
            for item in items:
                pic = item.get('pic_path') or item.get('picPath') or item.get('imageUrl')
                if not pic and item.get('imageInfo'):
                    pic = item['imageInfo'][0].get('imageUrl')
                if not pic:
                    continue
                pic = 'https:' + pic if pic.startswith('//') else pic.replace('http://', 'https://', 1)
                # Legacy search image hosts present a certificate for a different
                # host. Use the same asset on AliCDN's current image host.
                pic = re.sub(r'^https://g\.search[12]?\.alicdn\.com/img/bao/uploaded/i4/',
                             'https://img.alicdn.com/imgextra/', pic)
                key = hashlib.sha256(pic.encode()).hexdigest()[:24]
                records[key] = {'key': key, 'title': item.get('title') or item.get('short_title', ''),
                                'price': item.get('price') or item.get('localPrice'), 'picUrl': pic,
                                'auctionURL': item.get('auctionURL', ''),
                                'sourceRecordId': str(item.get('uniqpid', '')),
                                'source': 'taobao-watchcat-catalog', 'sourceQuery': q,
                                'sourceUrl': url, 'retrievedAt': now(), 'raw': item}

    def download(record):
        if taobao_item_id(record) is None:
            return None
        try:
            path = DATA / 'images' / (record['key'] + '.jpg')
            if not path.exists():
                r = session().get(record['picUrl'], timeout=20)
                r.raise_for_status()
                image = Image.open(BytesIO(r.content)).convert('RGB')
                image.thumbnail((640, 640))
                image.save(path, 'JPEG', quality=90)
            return record
        except Exception as error:
            print('image unavailable', record['key'], str(error), flush=True)
            return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        catalog = [x for x in pool.map(download, records.values()) if x]
    if not catalog:
        raise RuntimeError('No product images downloaded')
    model = load_model()
    vectors = []
    with torch.inference_mode():
        for offset in range(0, len(catalog), 8):
            batch = [tensor(Image.open(DATA / 'images' / (x['key'] + '.jpg'))) for x in catalog[offset:offset + 8]]
            vectors.append(model(torch.stack(batch)).numpy())
    np.save(DATA / 'vectors.npy', np.concatenate(vectors))
    (DATA / 'catalog.json').write_text(json.dumps(catalog, ensure_ascii=False, indent=2), encoding='utf-8')
    print('indexed', len(catalog), 'product images', flush=True)


class Engine:
    def __init__(self):
        self.model = load_model()
        self.catalog = json.loads((DATA / 'catalog.json').read_text(encoding='utf-8'))
        self.vectors = np.load(DATA / 'vectors.npy', allow_pickle=False)
        if self.vectors.shape[0] != len(self.catalog):
            raise ValueError('Catalog/vector count mismatch; rebuild index')
        keep = [i for i, record in enumerate(self.catalog) if taobao_item_id(record) is not None]
        self.catalog = [self.catalog[i] for i in keep]
        self.vectors = self.vectors[np.array(keep, dtype=np.int64)]
        if not self.catalog:
            raise ValueError('没有带淘宝来源和详情链接的商品，请重建图库')
        self.lock = threading.Lock()

    def search(self, image, limit=10):
        with self.lock, torch.inference_mode():
            vector = self.model(tensor(image)[None]).numpy()[0]
        scores = self.vectors @ vector
        indices = np.argsort(-scores)[:limit]
        items = [dict(public_record(self.catalog[int(i)]), visualScore=round(float(scores[i]), 6),
                      matchType='catalog-visual-similarity') for i in indices]
        return {'success': bool(items), 'provider': 'local-chinese-clip', 'items': items,
                'marketplace': 'taobao',
                'catalogSize': len(self.catalog), 'searchedAt': now(),
                'scope': 'Local catalog sourced from public Taobao watchcat snapshots; not live full-site Taobao search.',
                'scoreMeaning': 'Cosine similarity, not an exact-match probability.'}


def serve(port):
    from flask import Flask, jsonify, request
    from werkzeug.exceptions import HTTPException
    app = Flask(__name__)
    app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
    engine = Engine()

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(success=False, error=error.description), error.code

    @app.get('/health')
    def health():
        return jsonify(status='ready', provider='local-chinese-clip', catalogSize=len(engine.catalog))

    @app.post('/search')
    def search():
        try:
            payload = request.get_json()
            if not isinstance(payload, dict):
                raise ValueError('请求体必须是 JSON 对象')
            value = payload['imageBase64']
            if not isinstance(value, str):
                raise ValueError('imageBase64 必须是字符串')
            if value.startswith('data:'):
                value = value.split(',', 1)[1]
            content = base64.b64decode(value, validate=True)
            if len(content) > 10 * 1024 * 1024:
                raise ValueError('图片需小于 10MB')
            with warnings.catch_warnings():
                warnings.simplefilter('error', Image.DecompressionBombWarning)
                image = Image.open(BytesIO(content))
                if image.width * image.height > 25_000_000:
                    raise ValueError('图片像素数需小于 2500 万')
                image.load()
            result = engine.search(image)
            return jsonify(result)
        except (ValueError, KeyError, TypeError, OSError, IndexError,
                Image.DecompressionBombWarning, Image.DecompressionBombError) as error:
            return jsonify(success=False, error=str(error)), 400

    app.run(host='127.0.0.1', port=port, threaded=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--serve', type=int)
    parser.add_argument('--image', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.build:
        build_catalog()
    if args.image:
        result = Engine().search(Image.open(args.image))
        text = json.dumps(result, ensure_ascii=False, indent=2)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding='utf-8')
        print(text)
    if args.serve:
        serve(args.serve)


if __name__ == '__main__':
    main()
