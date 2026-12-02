#!/usr/bin/env python3
"""quackr.io 中国号码列表 + 单个号码短信页解析。"""
import json
import re
import sys

sys.path.insert(0, 'tools')
from sms_probe import get  # noqa: E402


def main():
    code, body = get('https://quackr.io/temporary-numbers/china')
    open('target/quackr_cn.html', 'w', encoding='utf-8').write(body)
    links = sorted(set(re.findall(r'href="([^"]*(?:temporary|sms)[^"]*)"', body)))
    nums = sorted(set(re.findall(r'\+?1[3-9]\d{9}', body)))
    print('len', len(body), 'numbers', len(nums))
    print('numbers', nums[:20])
    print('links', [l for l in links if 'china' in l][:30])
    # 打印包含数字的片段，找出详情页 URL 形态
    for m in re.finditer(r'1[3-9]\d{9}', body):
        s = body[max(0, m.start() - 200):m.start() + 120].replace('\n', ' ')
        print('CTX', s[-260:])
        print('---')
        if m.start() > 60000:
            break


if __name__ == '__main__':
    main()
