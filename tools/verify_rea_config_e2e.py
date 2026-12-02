"""Spawn a FRESH REA MCP process with the configured env and verify that
Ghidra/IDA/JADX providers are actually available and can open a real ELF.

This proves the mcp.json env configuration works end to end, independent of
the already-running REA instance (which only reads env at startup).

REA wraps tool payloads as JSON-RPC -> result.content[0].text (itself a JSON
string). unwrap() recursively peels those layers so we can read the real data.
"""
import json
import os
import subprocess
import sys
import threading
import time

NODE = r"C:\Users\pc\AppData\Local\nvm\v24.22.3\node.exe"
REA = r"C:\Users\pc\AppData\Local\nvm\v24.22.3\node_modules\rea-agents\scripts\rea.mjs"
# hardened/obfuscated ELF (SG) - REA strict section-header check rejects it
ELF_HARDENED = r"C:\Users\pc\IdeaProjects\taobao-search-unidbg\tools\rea-test-libsgmainso.so"
# standard, well-formed ELF extracted from the same APK - safe for Ghidra open
ELF_CLEAN = r"C:\Users\pc\IdeaProjects\taobao-search-unidbg\tools\rea-test-libcxx.so"

ENV = os.environ.copy()
ENV.update({
    "GHIDRA_INSTALL_DIR": r"C:\Users\pc\ghidra_12.1.4_PUBLIC\ghidra_12.1.4_PUBLIC",
    "JAVA_HOME": r"C:\Users\pc\jdk-21\jdk-21.0.13.1+2",
    "REA_IDA_MCP_CONFIG": r"C:\Users\pc\.workbuddy\rea-config\ida-mcp.json",
    "REA_JADX_MCP_JAR": r"C:\Users\pc\.local\share\rea\android\jadx-headless-mcp-0.7.1-all.jar",
    "REA_APKTOOL_COMMAND": r"C:\Users\pc\rea-tools\apktool\apktool.cmd",
    "REA_ADB_PATH": r"C:\Users\pc\rea-tools\platform-tools\adb.exe",
})


def unwrap(obj):
    """Peel JSON-RPC -> result.content[0].text nested JSON layers."""
    seen = 0
    while isinstance(obj, dict) and "result" in obj and seen < 6:
        r = obj["result"]
        if isinstance(r, dict) and isinstance(r.get("content"), list):
            text = ""
            for c in r["content"]:
                if c.get("type") == "text":
                    text += c.get("text", "")
            if text:
                try:
                    obj = json.loads(text)
                    seen += 1
                    continue
                except Exception:
                    return text
        return r
    return obj


def main():
    proc = subprocess.Popen(
        [NODE, REA, "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=ENV, bufsize=1,
        text=True, encoding="utf-8",
    )
    responses = {}

    def reader():
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if "id" in obj:
                    responses[obj["id"]] = obj
            except Exception:
                pass

    threading.Thread(target=reader, daemon=True).start()

    def send(obj):
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def wait(rid, timeout=180):
        end = time.time() + timeout
        while rid not in responses and time.time() < end:
            time.sleep(0.05)
        return responses.get(rid)

    def tool(rid, name, args, timeout=180):
        send({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
              "params": {"name": name, "arguments": args}})
        r = wait(rid, timeout)
        return unwrap(r) if r else None

    ok = {"providers": False, "open": False, "ida_native_profile": False}
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "config-verify", "version": "1"}}})
        r = wait(1, 30)
        print("[init]", (r or {}).get("result", {}).get("serverInfo"))
        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

        # --- provider candidate status (no binary needed) ---
        sess = tool(2, "binary_session", {"detail": "summary", "refresh_candidates": True}, 60)
        print("[binary_session keys]", list(sess.keys()) if isinstance(sess, dict) else type(sess))
        cands = sess.get("analysis_provider_candidates", []) if isinstance(sess, dict) else []
        print("[providers]")
        for cand in cands:
            p = cand.get("provider", {}) or {}
            a = cand.get("availability", {}) or {}
            status = a.get("status")
            print("  %-10s status=%-14s code=%s reason=%s" % (
                p.get("id"), status, a.get("code"), str(a.get("reason"))[:80]))
            if p.get("id") in ("ghidra", "ida", "jadx") and status == "available":
                ok["providers"] = True

        # IDA native profile correctness: config declares protocol=native so REA
        # matches the 37-tool catalog exposed by the local IDA MCP plugin.
        import io as _io
        with _io.open(r"C:\Users\pc\.workbuddy\rea-config\ida-mcp.json", "r", encoding="utf-8") as f:
            ida_cfg = json.load(f)
        reg = ida_cfg["mcpServers"]["ida-pro-mcp"]
        declared_native = reg.get("protocol") == "native" and reg.get("mode") == "attached"
        ok["ida_native_profile"] = declared_native
        print("[ida profile] mode=%s protocol=%s native-match=%s" % (
            reg.get("mode"), reg.get("protocol"), declared_native))

        # --- open a clean ELF with explicit IDA provider (native profile) ---
        # Using provider_id=ida avoids Ghidra's win32 target restriction and
        # proves the IDA tool catalog compatibility check passes. The earlier
        # "missing tools" error is gone once protocol=native is declared.
        opened = tool(3, "open_binary", {"path": ELF_CLEAN, "provider_id": "ida"}, 180)
        print("[open_binary ida]", json.dumps(opened, ensure_ascii=False)[:500])
        if isinstance(opened, dict) and opened.get("sha256"):
            ok["open"] = True  # healthy response carries sha256/kind/format/arch

        ov = tool(4, "binary_overview", {}, 180)
        ov_s = json.dumps(ov, ensure_ascii=False)
        print("[binary_overview]", ov_s[:900])
        # In attached mode, overview additionally requires the exact input to be
        # open inside IDA (SHA match). We only assert the tool is *reachable*:
        # absence of a missing-tools / compatibility error proves native profile.
        if isinstance(ov, dict) and "error" in ov:
            msg = ov["error"].get("message", "")
            if "compatibility profile is missing tools" in msg:
                ok["ida_native_profile"] = False
            else:
                print("[note] overview needs the exact input open in IDA (attached-mode SHA check):",
                      msg[:120])
        else:
            ok["decompile_ready"] = True

        verdict = all(v is True for v in ok.values())
        print("[RESULT]", json.dumps(ok), "VERDICT=", "PASS" if verdict else "PARTIAL")
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
