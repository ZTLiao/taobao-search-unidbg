#!/usr/bin/env python3
"""把真机 App 的 app_SGLib 状态目录同步到 unidbg rootfs。

用途：SG 的 10103 初始化会读取 app_SGLib 下的状态/配置；缺失时 70102 不产出
x-gst。桥接需先启动（默认 9191），设备上的 App 需已启动过一次。

  python tools/sync_sg_state.py --bridge http://127.0.0.1:9191 \
      --rootfs target/rootfs/default

默认跳过 *.lock（残锁会让下次 O_EXCL 直接走 EEXIST），--with-locks 可保留。
"""
import argparse
import base64
import json
import os
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = "data/user/0/com.taobao.taobao/app_SGLib"


def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.load(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bridge", default="http://127.0.0.1:9191")
    ap.add_argument("--rootfs", default=os.path.join(ROOT, "target", "rootfs", "default"))
    ap.add_argument("--with-locks", action="store_true")
    args = ap.parse_args()

    if not os.path.isdir(args.rootfs):
        raise SystemExit("rootfs 不存在: %s" % args.rootfs)
    state = get(args.bridge + "/sg-state")
    if state.get("error"):
        raise SystemExit("读取失败: %s" % state["error"])

    dest_root = os.path.join(args.rootfs, *APP.split("/"))
    os.makedirs(dest_root, exist_ok=True)
    copied = skipped = 0
    for ent in state.get("files", []):
        rel = ent.get("path", "").replace("\\", "/")
        if not rel or ".." in rel:
            continue
        out = os.path.join(dest_root, *rel.split("/"))
        if ent.get("dir"):
            os.makedirs(out, exist_ok=True)
            continue
        if not args.with_locks and rel.endswith(".lock"):
            skipped += 1
            continue
        data = get(args.bridge + "/sg-file?path=" + urllib.parse.quote(rel))
        if data.get("error"):
            print("skip", rel, data["error"])
            skipped += 1
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(base64.b64decode(data.get("b64", "")))
        copied += 1

    print("synced files=%d skipped=%d dest=%s" % (copied, skipped, dest_root))


if __name__ == "__main__":
    main()
