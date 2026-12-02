"""Batch-decrypt SG native SO obfuscated strings via IDA MCP py_eval.

SG `libsgmainso-*.so` hides all business strings with three XOR/add variants:
  sub_55094: plain = (cipher ^ key[i%keylen]) + delta
  sub_55130: plain = key[i%keylen] ^ (cipher - delta)
  sub_551CC: plain = (cipher ^ delta) - key[i%keylen]
Function pointer table: off_231C80; wrapper: sub_AE3C8.

This script feeds call parameters parsed from a decompiled init function
(e.g. tools/ida_sub_1543F8.c) into IDA's py_eval, resolves symbol addresses,
reads ciphertext bytes and prints all three candidate decryptions.

Usage:
  python tools/ida_decrypt_strings.py tools/ida_sub_1543F8.c
"""
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ida_mcp_client as c


def expr_to_addr(e):
    e = re.sub(r'\(_BYTE \*\)', '', e.strip()).replace('&', '')
    unit = lambda n: 8 if n.startswith('qword') else (4 if n.startswith('dword') else 1)
    m = re.match(r'(\w+)\[(\d+)\]\s*\+\s*(\d+)$', e)
    if m:
        return "idc.get_name_ea_simple('%s')+%d*%d+%d" % (
            m.group(1), int(m.group(2)), unit(m.group(1)), int(m.group(3)))
    m = re.match(r'(\w+)\[(\d+)\]$', e)
    if m:
        return "idc.get_name_ea_simple('%s')+%d*%d" % (
            m.group(1), int(m.group(2)), unit(m.group(1)))
    m = re.match(r'(\w+)\s*\+\s*(\d+)$', e)
    if m:
        return "idc.get_name_ea_simple('%s')+%d" % (m.group(1), int(m.group(2)))
    if re.match(r'^\w+$', e):
        return "idc.get_name_ea_simple('%s')" % e
    return None


def parse_calls(src, prefixes):
    s = re.sub(r'/\*0x[0-9A-Fa-f]+\*/', '', src)
    s = re.sub(r'\(\s*\n\s*', '( ', s)
    s = re.sub(r',\s*\n\s*', ', ', s)
    calls = []
    for p in prefixes:
        pat = re.compile(r'(?:' + p + r')\)\(\s*([^;]*?)\)\s*;')
        for m in pat.finditer(s):
            parts = [x.strip() for x in m.group(1).split(',')]
            if len(parts) == 6:
                calls.append(parts)
        pat2 = re.compile(p.replace(r'\[0\]', '') + r'\(([^;]*?)\)\s*;')
        for m in pat2.finditer(s):
            parts = [x.strip() for x in m.group(1).split(',')]
            if len(parts) == 6:
                calls.append(parts)
    return calls


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'tools/ida_sub_1543F8.c'
    src = open(path, encoding='utf-8').read()
    calls = parse_calls(src, [r'off_2DAC(?:20|28\[0\]|30)', r'off_2DA3(?:40|48\[0\]|50)'])
    lines = [
        "import ida_bytes, idc",
        "def rd(a,n): return bytes(ida_bytes.get_byte(a+i)&0xFF for i in range(n))",
        "def d1(C,K,D): return bytes(((C[i]^K[i%len(K)])+D)&0xFF for i in range(len(C)))",
        "def d2(C,K,D): return bytes((K[i%len(K)]^((C[i]-D)&0xFF))&0xFF for i in range(len(C)))",
        "def d3(C,K,D): return bytes(((C[i]^D)-K[i%len(K)])&0xFF for i in range(len(C)))",
    ]
    n = 0
    for dest, ln, cipher, key, kl, delta in calls:
        ce, ke = expr_to_addr(cipher), expr_to_addr(key)
        if not ce or not ke:
            continue
        ln, kl = ln.replace('u', ''), kl.replace('u', '')
        lines += [
            "try:",
            " C=rd(%s,%s);K=rd(%s,%s);D=%s" % (ce, ln, ke, kl, delta),
            " print(%d, repr(d1(C,K,D)), repr(d2(C,K,D)), repr(d3(C,K,D)))" % n,
            "except Exception as ex: print(%d,'ERR',ex)" % n,
        ]
        n += 1
    r = c.call('py_eval', {'code': '\n'.join(lines)})
    print(r.get('stdout', '') if isinstance(r, dict) else r)


if __name__ == '__main__':
    main()
