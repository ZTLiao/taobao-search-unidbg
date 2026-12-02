#!/usr/bin/env python3
"""找 quackr.io 的短信 API 端点。"""
import re
import sys

sys.path.insert(0, 'tools')
from sms_probe import get  # noqa: E402

body = open('target/quackr_8615555151447.html', encoding='utf-8').read()
scripts = re.findall(r'<script[^>]+src="([^"]+)"', body)
print('scripts:', scripts[:10])

for s in scripts[:6]:
    url = s if s.startswith('http') else 'https://quackr.io/' + s.lstrip('/')
    try:
        code, js = get(url)
    except Exception as e:  # noqa
        print('ERR', url, e)
        continue
    open('target/qk_%s.js' % re.sub(r'\W+', '_', s)[-40:], 'w', encoding='utf-8').write(js)
    print('JS', url, code, len(js))
    for m in sorted(set(re.findall(r'["\'`](/?(?:api|v1|v2)[^"\'`\s]{0,60})["\'`]', js)))[:40]:
        print('   endpoint', m)
    for m in sorted(set(re.findall(r'https?://[a-z0-9.\-]+quackr[^"\'`\s]{0,40}', js)))[:20]:
        print('   host', m)
