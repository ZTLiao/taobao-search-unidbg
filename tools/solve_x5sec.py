#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BAXIA x5sec 拼图挑战纯服务端求解器（Playwright + 滑块图像匹配）。

从 419 响应日志读取 x5secdata / Location，在受控 Chromium 中完成
captchacappuzzle 滑块验证，导出可用的 x5sec Cookie 供 H3 拍立淘请求复用。

用法：
  PURE_LONG_WUA_STATE=config/long-wua-state.json python tools/h3_image_search.py \\
      C:/tmp/tb_img/iphone18-pro.png C_h3_plt_chal
  python tools/solve_x5sec.py target/h3-verify-C_h3_plt_chal.log target/x5sec-cookie.txt
"""
import base64
import io
import json
import os
import re
import sys
import time

import numpy as np
from PIL import Image

UA = ("Mozilla/5.0 (Linux; Android 13; TrebleDroid vanilla Build/TQ3A.230805.001) "
      "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.6099.144 Mobile Safari/537.36")
CHROME = os.environ.get("CHROME_EXE",
    r"C:\Users\pc\AppData\Local\ms-playwright\chromium_headless_shell-1252\chrome-headless-shell-win64\chrome-headless-shell.exe")


def read_challenge(log_path):
    txt = io.open(log_path, encoding="utf-8", errors="replace").read()
    loc = re.search(r"\[receive report\] location = (\S+)", txt)
    sec = re.search(r"\[receive report\] set-cookie = (x5secdata=[^;]+)", txt)
    return (loc.group(1) if loc else "", sec.group(1) if sec else "")


def decode_data_uri(uri):
    m = re.match(r"data:image/[^;]+;base64,(.+)$", uri)
    return Image.open(io.BytesIO(base64.b64decode(m.group(1)))) if m else None


def solve_offset(bg_uri, piece_uri, top):
    """用 alpha 加权 SSD 在背景图上定位 50x50 拼图块，返回目标 x 偏移。"""
    B = decode_data_uri(bg_uri).convert("RGB")
    P = decode_data_uri(piece_uri).convert("RGBA")
    ba = np.asarray(B, dtype=np.float32)
    pa = np.asarray(P, dtype=np.float32)
    alpha = pa[:, :, 3:4] / 255.0
    p = pa[:, :, :3]
    y0 = int(top)
    if y0 + p.shape[0] > ba.shape[0]:
        y0 = max(0, ba.shape[0] - p.shape[0])
    best = (1e18, 0)
    for x in range(0, ba.shape[1] - p.shape[1] + 1):
        crop = ba[y0:y0 + p.shape[0], x:x + p.shape[1]]
        score = float((((crop - p) * alpha) ** 2).mean())
        if score < best[0]:
            best = (score, x)
    return best[1], best[0]


def drag_slider(page, offset):
    btn = page.locator("#puzzle-captcha-btn")
    box = btn.bounding_box()
    if not box:
        raise RuntimeError("滑块按钮不可见")
    x0 = box["x"] + box["width"] / 2
    y0 = box["y"] + box["height"] / 2
    page.mouse.move(x0, y0)
    page.mouse.down()
    steps = max(18, int(offset / 3))
    for i in range(1, steps + 1):
        # 轻微非线性轨迹，模拟真人拖动
        frac = i / steps
        ease = frac * frac * (3 - 2 * frac)
        page.mouse.move(x0 + offset * ease, y0 + (0.6 if i % 3 else -0.4), steps=1)
        page.wait_for_timeout(12)
    page.mouse.move(x0 + offset, y0, steps=2)
    page.wait_for_timeout(80)
    page.mouse.up()


def main():
    log_path = sys.argv[1] if len(sys.argv) > 1 else "target/h3-verify-C_h3_plt_chal.log"
    out = sys.argv[2] if len(sys.argv) > 2 else "target/x5sec-cookie.txt"
    url, secdata = read_challenge(log_path)
    if not url or not secdata:
        print("[X5SEC] no challenge in", log_path, flush=True)
        return 2
    print("[X5SEC] url=%s..." % url[:110], flush=True)

    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            executable_path=CHROME,
            args=["--disable-blink-features=AutomationControlled", "--no-sandbox",
                  "--disable-dev-shm-usage", "--ignore-certificate-errors"],
        )
        ctx = browser.new_context(
            user_agent=UA, viewport={"width": 390, "height": 844},
            device_scale_factor=1, is_mobile=True, has_touch=True,
            ignore_https_errors=True, locale="zh-CN",
        )
        ctx.add_init_script("""
            Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
            window.chrome = {runtime: {}};
            Object.defineProperty(navigator, 'plugins', {get: () => [1,2,3,4,5]});
            Object.defineProperty(navigator, 'languages', {get: () => ['zh-CN','zh']});
        """)
        k, v = secdata.split("=", 1)
        ctx.add_cookies([{"name": k, "value": v, "domain": ".taobao.com", "path": "/"}])
        page = ctx.new_page()
        page.goto(url, wait_until="domcontentloaded", timeout=30000)
        page.wait_for_selector("#puzzle-captcha-question-img", timeout=15000)
        page.wait_for_selector(".puzzle-captcha-puzzle img", timeout=15000)
        bg_uri = page.eval_on_selector("#puzzle-captcha-question-img", "e => e.src")
        piece_uri = page.eval_on_selector(".puzzle-captcha-puzzle img", "e => e.src")
        top = page.eval_on_selector(".puzzle-captcha-puzzle", "e => parseFloat(e.style.top) || 0")
        offset, score = solve_offset(bg_uri, piece_uri, top)
        print("[X5SEC] matched offset=%d score=%.1f top=%s" % (offset, score, top), flush=True)
        drag_slider(page, offset)
        page.wait_for_timeout(3500)
        page.screenshot(path="target/x5sec-after.png", full_page=True)
        cookies = {c["name"]: c["value"] for c in ctx.cookies()}
        result = page.eval_on_selector("#baxia-punish", "e => e.className + '|' + e.innerHTML.slice(0,200)")
        print("[X5SEC] result=", str(result)[:260], flush=True)
        print("[X5SEC] cookies=", [(n, len(v)) for n, v in cookies.items()], flush=True)
        x5sec = cookies.get("x5sec") or cookies.get("x5sec_b")
        browser.close()

    if x5sec:
        io.open(out, "w", encoding="utf-8").write("x5sec=" + x5sec)
        print("[X5SEC] VERDICT=PASS x5sec len=%d -> %s" % (len(x5sec), out), flush=True)
        return 0
    print("[X5SEC] VERDICT=FAIL no x5sec cookie", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
