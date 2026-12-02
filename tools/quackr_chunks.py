#!/usr/bin/env python3
"""从 quackr main.js 抽取 lazy chunk 列表，找出 messages 组件并读取其 API 调用。"""
import re
import sys

sys.path.insert(0, 'tools')
from sms_probe import get  # noqa: E402

js = open('target/qk_main_MYA2ZOEZ_js.js', encoding='utf-8').read()
chunks = sorted(set(re.findall(r'chunk-[A-Z0-9]+\.js', js)))
print('chunks', len(chunks), chunks[:50])

# messages 组件的 chunk 名可能在路由表里
for m in re.finditer(r'Messages\w*Component', js):
    print('CTX', js[max(0, m.start() - 250):m.start() + 60].replace('\n', ' '))

found = []
for c in chunks:
    url = 'https://quackr.io/' + c
    try:
        code, body = get(url, timeout=20)
    except Exception as e:  # noqa
        continue
    if 'Waiting on incoming' in body or 'messages' in body.lower() and 'number' in body.lower():
        open('target/qkchunk_' + c, 'w', encoding='utf-8').write(body)
        hits = [x for x in re.findall(r'["\'`](/[a-z0-9_\-/{}.:]{3,70})["\'`]', body)]
        print('CHUNK', c, len(body), 'paths', sorted(set(hits))[:20])
        found.append(c)
print('found', found)
