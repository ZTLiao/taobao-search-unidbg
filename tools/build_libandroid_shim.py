#!/usr/bin/env python3
"""构造最小 ARM64 ELF64 共享库 native/libandroid.so，补齐 SG BCU 所需的 ALooper_* 符号。

真机 libandroid.so 提供 ALooper_acquire / ALooper_release / ALooper_pollAll 等 NDK API；
unidbg AndroidResolver(23) 无该库，导致 dlopen("libandroid.so") 失败，
BCU 任务报 error=4003 / "ALooper_acquire" 并在 repTd.json?e=2055 上报 failed_tasks。
本 shim 只提供符号与最小安全返回（指针函数 NULL、int 函数 -1/0），纯服务端补环境，
不涉及任何真机身份或设备态。
"""
import struct
import os

# (symbol, return_kind): ptr -> x0=0, int -> w0=0, void -> just ret
SYMBOLS = [
    ("ALooper_forThread", "ptr"),
    ("ALooper_prepare", "ptr"),
    ("ALooper_acquire", "void"),
    ("ALooper_release", "void"),
    ("ALooper_pollAll", "int"),
    ("ALooper_pollOnce", "int"),
    ("ALooper_wake", "void"),
    ("ALooper_addFd", "int"),
    ("ALooper_removeFd", "int"),
    ("AInputQueue_attachLooper", "void"),
    ("AInputQueue_detachLooper", "void"),
    ("ANativeActivity_finish", "void"),
    ("ASensorManager_getInstance", "ptr"),
]

STUB = {
    "ptr":  bytes.fromhex("000080d2c0035fd6"),  # mov x0, #0 ; ret
    "int":  bytes.fromhex("00008052c0035fd6"),  # mov w0, #0 ; ret
    "void": bytes.fromhex("c0035fd6"),          # ret
}


def sysv_hash(name):
    h = 5381
    for c in name.encode("ascii"):
        h = ((h << 5) + h + c) & 0xFFFFFFFF
    return h


def build():
    # ---- 字符串表 ----
    dynstr = bytearray(b"\x00")
    str_off = {}
    def add_str(s):
        if s not in str_off:
            str_off[s] = len(dynstr)
            dynstr.extend(s.encode("ascii") + b"\x00")
        return str_off[s]
    add_str("libandroid.so")
    for name, _ in SYMBOLS:
        add_str(name)
    while len(dynstr) % 8:
        dynstr.append(0)

    # ---- 代码段（每个符号一个 16B 对齐 stub）----
    code = bytearray()
    sym_code_off = {}
    for name, kind in SYMBOLS:
        sym_code_off[name] = len(code)
        code.extend(STUB[kind])
        while len(code) % 16:
            code.append(0)
    code_off = 0xB0
    str_off_abs = code_off + len(code)
    sym_off_abs = str_off_abs + len(dynstr)
    sym_off_abs = (sym_off_abs + 7) & ~7
    hash_off_abs = sym_off_abs + 24 * (len(SYMBOLS) + 1)
    dyn_off_abs = (hash_off_abs + 16 + 4 * (len(SYMBOLS) + 1) + 7) & ~7

    # ---- .dynsym (Elf64_Sym, 24B) ----
    dynsym = bytearray(24)  # null entry
    nbucket = 3
    buckets = [0] * nbucket
    chains = [0] * (len(SYMBOLS) + 1)
    for idx, (name, _) in enumerate(SYMBOLS, 1):
        st_name = str_off[name]
        st_info = (1 << 4) | 2  # STB_GLOBAL | STT_FUNC
        st_other = 0
        st_shndx = 1
        st_value = code_off + sym_code_off[name]
        st_size = len(STUB[dict(SYMBOLS)[name]])
        dynsym.extend(struct.pack("<IBBHQQ", st_name, st_info, st_other, st_shndx, st_value, st_size))
        b = sysv_hash(name) % nbucket
        chains[idx] = buckets[b]
        buckets[b] = idx

    # ---- .hash (SysV) ----
    elf_hash = bytearray()
    elf_hash.extend(struct.pack("<II", nbucket, len(SYMBOLS) + 1))
    for b in buckets:
        elf_hash.extend(struct.pack("<I", b))
    for c in chains:
        elf_hash.extend(struct.pack("<I", c))

    # ---- .dynamic ----
    dynamic = bytearray()
    def dt(tag, val):
        dynamic.extend(struct.pack("<qQ", tag, val))
    DT_HASH = 4
    DT_STRTAB = 5
    DT_SYMTAB = 6
    DT_STRSZ = 10
    DT_SYMENT = 11
    DT_SONAME = 14
    DT_NULL = 0
    dt(DT_HASH, hash_off_abs)
    dt(DT_STRTAB, str_off_abs)
    dt(DT_SYMTAB, sym_off_abs)
    dt(DT_STRSZ, len(dynstr))
    dt(DT_SYMENT, 24)
    dt(DT_SONAME, str_off["libandroid.so"])
    dt(DT_NULL, 0)

    dyn_end_abs = dyn_off_abs + len(dynamic)
    shstrtab = bytearray(b"\x00")
    sh_names = {}
    def add_shname(s):
        if s not in sh_names:
            sh_names[s] = len(shstrtab)
            shstrtab.extend(s.encode("ascii") + b"\x00")
        return sh_names[s]
    for s in [".text", ".dynstr", ".dynsym", ".hash", ".dynamic", ".shstrtab"]:
        add_shname(s)
    shstr_off_abs = (dyn_end_abs + 7) & ~7
    shoff = (shstr_off_abs + len(shstrtab) + 7) & ~7
    # 7 sections: NULL, .text, .dynstr, .dynsym, .hash, .dynamic, .shstrtab
    SH_STRTAB = 3
    SH_SYMTAB = 2
    SH_DYNSYM = 11
    SH_HASH = 5
    SH_DYNAMIC = 6
    SHF_WRITE = 1
    SHF_ALLOC = 2
    SHF_EXEC = 4
    SH_PROGBITS = 1
    SH_SYMTAB = 2
    add_shname(".symtab")
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),  # NULL
        (add_shname(".text"), SH_PROGBITS, SHF_ALLOC | SHF_EXEC, code_off, code_off, len(code), 0, 0, 4, 0),
        (add_shname(".dynstr"), SH_STRTAB, SHF_ALLOC, str_off_abs, str_off_abs, len(dynstr), 0, 0, 1, 0),
        (add_shname(".dynsym"), SH_DYNSYM, SHF_ALLOC, sym_off_abs, sym_off_abs, len(dynsym), 2, 1, 8, 24),
        (add_shname(".hash"), SH_HASH, SHF_ALLOC, hash_off_abs, hash_off_abs, len(elf_hash), 3, 0, 4, 0),
        (add_shname(".dynamic"), SH_DYNAMIC, SHF_ALLOC | SHF_WRITE, dyn_off_abs, dyn_off_abs, len(dynamic), 2, 0, 8, 16),
        (add_shname(".shstrtab"), SH_STRTAB, 0, shstr_off_abs, shstr_off_abs, len(shstrtab), 0, 0, 1, 0),
        (sh_names[".symtab"], SH_SYMTAB, 0, sym_off_abs, sym_off_abs, len(dynsym), 2, 1, 8, 24),
    ]
    total = shoff + 64 * len(sections)
    total = (total + 0xFFF) & ~0xFFF

    buf = bytearray(total)
    # ELF header
    e_ident = bytes([0x7F]) + b"ELF" + bytes([2, 1, 1, 3, 0]) + b"\x00" * 7
    struct.pack_into("<16sHHIQQQIHHHHHH", buf, 0,
                     e_ident, 3, 183, 1, 0, 64, shoff, 0,
                     64, 56, 2, 64, len(sections), 6)
    # PT_LOAD
    struct.pack_into("<IIQQQQQQ", buf, 64,
                     1, 5, 0, 0, 0, total, total, 0x1000)
    # PT_DYNAMIC
    struct.pack_into("<IIQQQQQQ", buf, 64 + 56,
                     2, 6, dyn_off_abs, dyn_off_abs, dyn_off_abs, len(dynamic), len(dynamic), 8)
    buf[code_off:code_off + len(code)] = code
    buf[str_off_abs:str_off_abs + len(dynstr)] = dynstr
    buf[sym_off_abs:sym_off_abs + len(dynsym)] = dynsym
    buf[hash_off_abs:hash_off_abs + len(elf_hash)] = elf_hash
    buf[dyn_off_abs:dyn_off_abs + len(dynamic)] = dynamic
    buf[shstr_off_abs:shstr_off_abs + len(shstrtab)] = shstrtab
    for i, sec in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + 64 * i, *sec)

    os.makedirs("native", exist_ok=True)
    out = "native/libandroid.so"
    with open(out, "wb") as f:
        f.write(buf)
    print("wrote %s (%dB), symbols=%d, code=0x%x dynstr=0x%x dynsym=0x%x hash=0x%x dynamic=0x%x"
          % (out, len(buf), len(SYMBOLS), code_off, str_off_abs, sym_off_abs, hash_off_abs, dyn_off_abs))


if __name__ == "__main__":
    build()
