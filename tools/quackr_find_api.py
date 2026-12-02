#!/usr/bin/env python3
"""在 quackr main.js 中定位短信/号码 API 路径。"""
import re

js = open('target/qk_main_MYA2ZOEZ_js.js', encoding='utf-8').read()
print('len', len(js))
hosts = sorted(set(re.findall(r'https?://[a-zA-Z0-9.\-]+', js)))
print('hosts', hosts[:40])
paths = sorted(set(re.findall(r'["\'`](/[a-z0-9_\-/{}.:]{3,60})["\'`]', js)))
print('paths', [p for p in paths if not p.startswith('/assets')][:120])
for kw in ('messages', 'temporary-numbers', 'apiUrl', 'environment'):
    for m in list(re.finditer(kw, js))[:6]:
        print('==', kw, '==', js[max(0, m.start() - 150):m.start() + 200].replace('\n', ' '))
