#!/usr/bin/env python3
"""定位 quackr 号码消息的数据来源（API/WS）。"""
import re

js = open('target/qk_main_MYA2ZOEZ_js.js', encoding='utf-8').read()
pats = ['getMessages', 'messageService', 'inbox', 'socket', 'EventSource',
        'wss://', 'poll', 'numbers/', 'free-number', 'receive']
for p in pats:
    hits = [m.start() for m in re.finditer(re.escape(p), js)]
    print('== %s (%d)' % (p, len(hits)))
    for h in hits[:3]:
        print('   ', js[max(0, h - 180):h + 220].replace('\n', ' '))
