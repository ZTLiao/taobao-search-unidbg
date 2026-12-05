#!/usr/bin/env python3
"""IDA Pro MCP 轻量 CLI 客户端（本地 127.0.0.1:13337）。

用法：
  python tools/ida_mcp.py <tool_name> '<json params>'
  python tools/ida_mcp.py --list
例：
  python tools/ida_mcp.py py_eval '{"code":"import idaapi; print(idaapi.get_input_file_path())"}'
  python tools/ida_mcp.py decompile '{"address":"0x17d424"}'
"""
import json
import sys
import urllib.request

URL = "http://127.0.0.1:13337/mcp"


def call(method, params, req_id=1):
    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode()
    req = urllib.request.Request(URL, data=body, headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    })
    with urllib.request.urlopen(req, timeout=300) as r:
        raw = r.read().decode("utf-8", "replace")
    # 可能是 SSE
    if raw.lstrip().startswith("event:") or "\ndata:" in raw:
        chunks = []
        for line in raw.splitlines():
            if line.startswith("data:"):
                chunks.append(line[5:].strip())
        raw = "".join(chunks)
    return json.loads(raw)


def main(argv):
    if len(argv) < 2 or argv[1] == "--list":
        resp = call("tools/list", {}, 2)
        for t in resp.get("result", {}).get("tools", []):
            print(t["name"])
        return 0
    name = argv[1]
    params = json.loads(argv[2]) if len(argv) > 2 else {}
    resp = call("tools/call", {"name": name, "arguments": params}, 3)
    if "error" in resp:
        print(json.dumps(resp["error"], ensure_ascii=False, indent=2))
        return 1
    result = resp.get("result", {})
    # content 里通常是 text
    for c in result.get("content", []):
        txt = c.get("text", "")
        print(txt)
    if result.get("isError"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
