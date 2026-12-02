"""Bootstrap script executed inside IDA via -S to start the MCP HTTP server.

The ida_mcp plugin is installed in %APPDATA%\\Hex-Rays\\IDA Pro\\plugins.
serve() runs the HTTP listener in a daemon background thread so the IDA GUI
main loop stays alive and @idasync callbacks still execute on the main thread.
"""
import os
import sys
import traceback

HOST = "127.0.0.1"
PORT = 13337
MARKER_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "ida_mcp_status.txt"
)


def mark(msg):
    try:
        with open(MARKER_FILE, "a", encoding="utf-8") as f:
            f.write(msg + "\n")
    except Exception:
        pass
    print("[MCP] " + msg)


plugin_dir = os.path.join(
    os.environ.get("APPDATA", ""), "Hex-Rays", "IDA Pro", "plugins"
)
if plugin_dir not in sys.path:
    sys.path.insert(0, plugin_dir)

try:
    import ida_mcp
    from ida_mcp import MCP_SERVER, IdaMcpHttpRequestHandler, init_caches

    try:
        init_caches()
    except Exception as exc:
        mark("cache init failed: %s" % exc)

    if MCP_SERVER._running:
        mark("already running")
    else:
        MCP_SERVER.serve(HOST, PORT, request_handler=IdaMcpHttpRequestHandler)
        mark("listening on http://%s:%d/mcp" % (HOST, PORT))
except Exception:
    mark("FAILED:\n" + traceback.format_exc())
