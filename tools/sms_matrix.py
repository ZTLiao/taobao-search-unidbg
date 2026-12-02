#!/usr/bin/env python3
"""批量探测接码平台可达性与中国号码支持。"""
import re
import sys

sys.path.insert(0, 'tools')
from sms_probe import get  # noqa: E402

SITES = [
    'https://sms.cx/',
    'https://sms.cx/en',
    'https://quackr.io/temporary-numbers/china',
    'https://receive-smss.com/sms/8615555151447/',
    'https://smsreceivefree.com/country/china',
    'https://anonymsms.com/temporary-phone-number/china/',
    'https://temp-number.com/temporary-numbers/china',
    'https://sms-online.co/receive-free-sms/china',
    'https://receive-sms-online.info/china',
    'https://smsnumbersonline.com/china/',
    'https://receivesms.co/',
    'https://sms-receive.net/',
    'https://onlinesim.io/free-numbers/china',
    'https://smstome.com/country/china',
    'https://freephonenum.com/china',
    'https://receive-sms.cc/China-Phone-Number/',
    'https://sms24.me/en/numbers/86',
    'https://api.sms-activate.org/stubs/handler_api.php?api_key=&action=getNumbersStatus&country=0',
]

for u in SITES:
    try:
        code, body = get(u, timeout=15)
        nums = sorted(set(re.findall(r'1[3-9]\d{9}', body)))
        print('OK  %-60s %s len=%-7d nums=%s' % (u, code, len(body), nums[:5]))
    except Exception as e:  # noqa
        print('ERR %-60s %s %s' % (u, type(e).__name__, str(e)[:60]))
