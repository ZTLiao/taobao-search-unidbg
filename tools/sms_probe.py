#!/usr/bin/env python3
"""探查可用的免费接码平台（中国号码），输出号码与短信列表入口。"""
import re
import sys
import urllib.request

UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')


def get(url, timeout=25, proxy=None):
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({'http': proxy, 'https': proxy}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    op = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={
        'User-Agent': UA,
        'Accept': 'text/html,application/json,*/*',
        'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
    })
    with op.open(req, timeout=timeout) as r:
        return r.status, r.read().decode('utf-8', 'ignore')


def probe(url, pattern=r'1[3-9]\d{9}'):
    try:
        code, body = get(url)
        nums = sorted(set(re.findall(pattern, body)))
        print('OK  %-45s %s len=%d nums=%s' % (url, code, len(body), nums[:8]))
        return body
    except Exception as e:  # noqa
        print('ERR %-45s %s %s' % (url, type(e).__name__, str(e)[:70]))
        return None


if __name__ == '__main__':
    urls = sys.argv[1:] or [
        'https://sms.cx/',
        'https://sms.cx/china/',
        'https://receive-smss.com/',
        'https://sms24.me/en/numbers/china',
        'https://quackr.io/temporary-numbers/china',
    ]
    for u in urls:
        probe(u)
