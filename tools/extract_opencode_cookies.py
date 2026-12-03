"""Read Taobao cookies from the OpenCode in-app Chromium profile.

Chromium encrypts cookie values with a DPAPI-protected AES-GCM key. This script
stops only Chromium's NetworkService long enough to copy the locked Cookies DB,
then decrypts matching cookies for the Taobao domains.

Usage (PowerShell, project root):
  python tools/extract_opencode_cookies.py
  python tools/extract_opencode_cookies.py --include-only cookie2,unb,sktrack,_tb_token_
  python tools/extract_opencode_cookies.py --no-kill

Output: target/taobao-browser-cookie.txt (single Cookie header), keys on stdout.
The script does not upload values anywhere.
"""
import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

COOKIE_HOSTS = ("%taobao.com", "%tmall.com", "%alicdn.com", "%mmstat.com")
KEEP = {"cookie2", "unb", "sktrack", "_tb_token_", "t", "isg", "cna", "x5secdata",
        "xlly_s", "thw", "tfstk", "_cc_", "tracknick", "lgc", "dnk", "cancelledSubSites"}

class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

def dpapi_unprotect(data: bytes) -> bytes:
    src = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_char)))
    out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out)):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)

def find_profile() -> Path:
    appdata = Path(os.environ["APPDATA"])
    candidates = [appdata / "ai.opencode.desktop" / "Partitions" / "opencode-browser"]
    for base in candidates:
        if (base / "Network" / "Cookies").is_file():
            return base
    raise SystemExit("OpenCode browser profile not found; open a tab first")

def kill_network_service() -> bool:
    """Stop Chromium's NetworkService so the exclusive Cookies lock is released."""
    ps = (
        "Get-CimInstance Win32_Process | "
        "Where-Object { $_.Name -eq 'OpenCode.exe' -and $_.CommandLine -match 'network.mojom.NetworkService' } | "
        "Select-Object -ExpandProperty ProcessId"
    )
    try:
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True)
        pids = [int(x) for x in out.split() if x.strip().isdigit()]
        for pid in pids:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, text=True)
        return bool(pids)
    except Exception:
        return False

def copy_cookies(profile: Path, kill: bool) -> Path:
    src = profile / "Network" / "Cookies"
    dst = Path(tempfile.gettempdir()) / "opencode-taobao-cookies.db"
    for attempt in range(3):
        try:
            shutil.copyfile(src, dst)
            return dst
        except PermissionError:
            if kill and attempt == 0:
                kill_network_service()
        except OSError:
            if kill and attempt == 0:
                kill_network_service()
    raise SystemExit("Cookies DB is locked; close the in-app browser or retry with --kill")

def find_local_state(profile: Path) -> Path:
    cur = profile
    for _ in range(5):
        candidate = cur / "Local State"
        if candidate.is_file():
            return candidate
        cur = cur.parent
    raise SystemExit("Local State not found")

def aes_key(profile: Path) -> bytes:
    state = json.loads(find_local_state(profile).read_text(encoding="utf-8"))
    key = base64.b64decode(state["os_crypt"]["encrypted_key"])
    if key.startswith(b"DPAPI"):
        key = key[5:]
    return dpapi_unprotect(key)

def decrypt(value: bytes, key: bytes) -> str:
    if value.startswith(b"v10"):
        nonce, body = value[3:15], value[15:]
        return AESGCM(key).decrypt(nonce, body, None).decode("utf-8", "ignore")
    return value.decode("utf-8", "ignore")

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", help="explicit Chromium profile directory")
    ap.add_argument("--no-kill", action="store_true", help="do not stop NetworkService")
    ap.add_argument("--include-only", default="", help="comma-separated cookie names")
    ap.add_argument("--out", default="target/taobao-browser-cookie.txt")
    args = ap.parse_args()

    profile = Path(args.profile) if args.profile else find_profile()
    db = copy_cookies(profile, kill=not args.no_kill)
    key = aes_key(profile)

    conn = sqlite3.connect(str(db))
    where = " or ".join("host_key like ?" for _ in COOKIE_HOSTS)
    rows = conn.execute(
        f"select host_key,name,value,encrypted_value,expires_utc from cookies where {where}",
        COOKIE_HOSTS,
    ).fetchall()
    conn.close()

    wanted = {x.strip() for x in args.include_only.split(",") if x.strip()} if args.include_only else KEEP
    pairs = []
    seen = set()
    for host, name, plain, enc, _expires in rows:
        if name not in wanted or name in seen:
            continue
        seen.add(name)
        val = plain if plain else decrypt(enc or b"", key)
        if val:
            pairs.append((name, val))
    if not pairs:
        print("No Taobao cookies found. Log in at https://login.taobao.com first.")
        return 2

    header = "; ".join(f"{k}={v}" for k, v in pairs)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(header, encoding="utf-8")
    print("domains:", ", ".join(sorted({r[0] for r in rows})))
    print("keys:", ", ".join(k for k, _ in pairs))
    print("saved:", out.resolve())
    if not ({"cookie2", "unb"} <= {k for k, _ in pairs}):
        print("warning: cookie2/unb missing; page is not logged in")
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
