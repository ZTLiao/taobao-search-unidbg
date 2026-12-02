#!/usr/bin/env python3
"""抓 quackr.io 单个中国号码的短信内容。"""
import re
import sys

sys.path.insert(0, 'tools')
from sms_probe import get  # noqa: E402


def show(number, out):
    url = 'https://quackr.io/temporary-numbers/china/%s' % number
    try:
        code, body = get(url)
    except Exception as e:  # noqa
        print('ERR', url, type(e).__name__, str(e)[:80])
        return
    open(out, 'w', encoding='utf-8').write(body)
    print('OK', url, code, 'len', len(body))
    # 提取可见文本
    text = re.sub(r'<script.*?</script>', ' ', body, flags=re.S)
    text = re.sub(r'<style.*?</style>', ' ', text, flags=re.S)
    text = re.sub(r'<[^>]+>', '\n', text)
    lines = [l.strip() for l in text.split('\n') if l.strip()]
    print('LINES', len(lines))
    for l in lines[:80]:
        print(' ', l[:160])


if __name__ == '__main__':
    nums = sys.argv[1:] or ['8615555151447', '8618555032655']
    for n in nums:
        show(n, 'target/quackr_%s.html' % n)
