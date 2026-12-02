"""Thin JSON-RPC client for the local IDA MCP server (127.0.0.1:13337)."""
import json
import sys
import urllib.request

URL = "http://127.0.0.1:13337/mcp"


def call(tool, args=None, rid=1):
    params = {"name": tool, "arguments": args or {}}
    payload = json.dumps({
        "jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": params
    }).encode("utf-8")
    req = urllib.request.Request(URL, data=payload, headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    })
    with urllib.request.urlopen(req, timeout=180) as resp:
        raw = resp.read().decode("utf-8", "replace")
    d = json.loads(raw)
    if "error" in d:
        return {"error": d["error"]}
    result = d.get("result", {})
    # MCP content blocks -> plain text
    blocks = result.get("content", [])
    texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
    out = "\n".join(texts)
    try:
        return json.loads(out)
    except Exception:
        return out if out else result


def rpc(method, params=None, rid=1):
    payload = json.dumps({
        "jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}
    }).encode("utf-8")
    req = urllib.request.Request(URL, data=payload, headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    })
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


if __name__ == "__main__":
    tool = sys.argv[1]
    raw_args = sys.argv[2] if len(sys.argv) > 2 else "{}"
    res = call(tool, json.loads(raw_args))
    if isinstance(res, (dict, list)):
        print(json.dumps(res, ensure_ascii=False, indent=2)[:20000])
    else:
        print(str(res)[:20000])
