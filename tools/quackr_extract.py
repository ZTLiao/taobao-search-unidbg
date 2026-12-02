#!/usr/bin/env python3
"""从 quackr 号码页提取消息列表（页面内嵌 JSON）。"""
import json
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'target/quackr_8615555151447.html'
body = open(path, encoding='utf-8').read()

# 找 __NUXT__ / window.__ 数据
for marker in ('__NUXT__', '__NEXT_DATA__', 'window.__', 'application/ld+json'):
    idx = body.find(marker)
    print(marker, 'at', idx)

m = re.search(r'window\.__NUXT__\s*=\s*(\{.*?\});?\s*</script>', body, re.S)
if not m:
    m = re.search(r'__NUXT__\s*=\s*(\{.*?\})\s*</script>', body, re.S)
if m:
    raw = m.group(1)
    print('nuxt json len', len(raw))
    open('target/quackr_nuxt.json', 'w', encoding='utf-8').write(raw)
    # 消息关键字
    for kw in ('message', 'body', 'content', 'otp', 'code', 'sender'):
        print(kw, raw.count(kw))
    # 简单打印含 message 的片段
    for mm in list(re.finditer(r'message', raw, re.I))[:10]:
        print('CTX', raw[max(0, mm.start() - 80):mm.start() + 200])
        print('--')
else:
    print('no nuxt data; text search')
    for kw in ('SMS', 'messages', 'No messages', 'waiting'):
        for mm in list(re.finditer(kw, body))[:5]:
            print(kw, 'CTX', re.sub(r'\s+', ' ', body[max(0, mm.start() - 100):mm.start() + 150]))
