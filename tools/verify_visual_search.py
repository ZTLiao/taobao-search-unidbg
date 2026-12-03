"""Exercise actual visual embeddings with held-out photo and transformed catalog images."""
from io import BytesIO
import argparse
import base64
import json
import time
from PIL import Image, ImageDraw, ImageOps
from visual_image_search import DATA, ROOT, Engine, public_record, session
import numpy as np


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api-url', help='Java image-search endpoint for an additional live API check')
    args = parser.parse_args()
    engine = Engine()
    evidence = []
    images = [('phone-photo', Image.open(ROOT / 'tools/assets/iphone18.jpg'), None, False)]
    for query in ['白色运动鞋', '连衣裙', '保温杯']:
        record = next(x for x in engine.catalog if x['sourceQuery'] == query)
        original = Image.open(DATA / 'images' / (record['key'] + '.jpg'))
        altered = ImageOps.pad(original.resize((180, 190)), (240, 240), color='white')
        buf = BytesIO()
        altered.save(buf, 'JPEG', quality=65)
        images.append((query + '-transformed', Image.open(BytesIO(buf.getvalue())), record['key'], False))
        images.append((query + '-excluded', original.copy(), record['key'], True))
    rows = []
    catalog, vectors = engine.catalog, engine.vectors
    for name, image, expected, excluded in images:
        if excluded:
            source = next(x for x in catalog if x['key'] == expected)
            item_id = public_record(source).get('itemId')
            # Exclude the query product and visually identical assets before
            # searching; transformed self-retrieval alone cannot test relevance.
            i = next(i for i, x in enumerate(catalog) if x['key'] == expected)
            keep = [j for j, x in enumerate(catalog)
                    if x['key'] != expected and public_record(x).get('itemId') != item_id
                    and float(vectors[j] @ vectors[i]) < 0.98]
            engine.catalog = [catalog[j] for j in keep]
            engine.vectors = vectors[np.array(keep)]
        try:
            result = engine.search(image, limit=5)
        finally:
            engine.catalog, engine.vectors = catalog, vectors
        if expected and not excluded:
            assert any(x['key'] == expected for x in result['items']), name
        if excluded:
            assert all(x['key'] != expected for x in result['items']), name
        evidence.append({'case': name, 'expectedCatalogKey': expected, 'result': result,
                         'note': ('Query product and near-identical image vectors excluded; inspect other-product relevance.' if excluded else
                                  'Transformed catalog image checks retrieval mechanics, not held-out product accuracy.' if expected else
                                  'Held-out project photo; no query keywords passed to search.')})
        row = Image.new('RGB', (220 * 6, 280), 'white')
        for i, pic in enumerate([image] + [Image.open(DATA / 'images' / (x['key'] + '.jpg')) for x in result['items']]):
            row.paste(ImageOps.contain(pic.convert('RGB'), (210, 240)), (i * 220, 30))
        ImageDraw.Draw(row).text((10, 5), name.encode('ascii', errors='replace').decode(), fill='black')
        rows.append(row)
        print(name, 'top:', result['items'][0]['title'], result['items'][0]['visualScore'])
    canvas = Image.new('RGB', (1320, len(rows) * 280), 'white')
    for i, row in enumerate(rows):
        canvas.paste(row, (0, i * 280))
    canvas.save(DATA / 'verification.jpg')
    (DATA / 'verification.json').write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding='utf-8')
    if args.api_url:
        client = session()
        started = time.monotonic()
        response = client.post(args.api_url, json={'imageBase64': base64.b64encode(
            (ROOT / 'tools/assets/iphone18.jpg').read_bytes()).decode('ascii')}, timeout=60)
        result = response.json()
        assert response.status_code == 200 and result['success'] and len(result['items']) == 10
        assert result['rawData']['catalogSize'] == len(catalog)
        assert result['rawData']['marketplace'] == 'taobao'
        assert all(x['marketplace'] == 'taobao' and x['auctionURL'] ==
                   'https://item.taobao.com/item.htm?id=' + x['itemId'] for x in result['items'])
        assert all('raw' not in x and 'sid=' not in x.get('auctionURL', '') for x in result['items'])
        elapsed = round(time.monotonic() - started, 3)
        (DATA / 'java-api-result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
        cases = [{}, {'imageBase64': '%%%invalid'},
                 {'imageBase64': 'data:image/jpeg;base64'},
                 {'imageBase64': base64.b64encode(b'not an image').decode('ascii')},
                 {'imageBase64': 'aA==', 'region': '1,2,3,4'}]
        errors = []
        for payload in cases:
            r = client.post(args.api_url, json=payload, timeout=10)
            failure = r.json()
            assert failure['success'] is False, payload
            errors.append({'request': payload, 'httpStatus': r.status_code, 'response': failure})
        (DATA / 'java-api-errors.json').write_text(json.dumps(errors, ensure_ascii=False, indent=2), encoding='utf-8')
        print('Live Java API: 10 items,', elapsed, 'seconds;', len(cases), 'invalid inputs rejected')


if __name__ == '__main__':
    main()
