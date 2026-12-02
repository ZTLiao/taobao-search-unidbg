#!/usr/bin/env python3
"""Run the installed App's image business chain, once or as a local HTTP service.

No login/SMS requests, identity replacement, or security checks are modified.
"""
import argparse
import base64
import json
import subprocess
import sys
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import frida

ROOT = Path(__file__).resolve().parents[1]


def build_probe(bundle):
    # The old builder executes require_agent(), which installs a native hook.
    # Initialize only the Java runtime for this isolated business probe.
    bridge = (ROOT / 'tools/frida/java_bridge.js').read_text(encoding='utf-8')
    marker = '  require_agent();'
    if bridge.count(marker) != 1:
        raise ValueError('Java runtime entry marker changed')
    bridge = bridge.replace(marker, '', 1)
    source = (ROOT / 'tools/frida/image_business_probe.js').read_text(encoding='utf-8')
    bundle.write_text(bridge + '\n' + source, encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--device', required=True, help='Exact Frida/ADB device ID')
    parser.add_argument('--package', default='com.taobao.taobao')
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--image', type=Path)
    source.add_argument('--image-url')
    parser.add_argument('--serve', type=int, help='Listen on 127.0.0.1 at this port')
    parser.add_argument('--timeout-ms', type=int, default=35000)
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'target' / 'image-business')
    args = parser.parse_args()
    if not args.serve and not args.image and not args.image_url:
        parser.error('provide --image, --image-url, or --serve')
    args.output_dir.mkdir(parents=True, exist_ok=True)
    bundle = args.output_dir / 'image_business_probe_bundle.js'
    build_probe(bundle)
    device = frida.get_device(args.device, timeout=5)
    processes = [p for p in device.enumerate_processes() if p.name == args.package]
    if processes:
        pid = processes[0].pid
    else:
        # Frida on some Android versions reports the display label (e.g. 淘宝).
        output = subprocess.check_output(
            ['adb', '-s', args.device, 'shell', 'pidof', args.package], timeout=5)
        pids = output.decode().split()
        if not pids:
            raise SystemExit('App main process not found; open the installed App first.')
        pid = int(pids[0])
    session = device.attach(pid)
    try:
        script = session.create_script(bundle.read_text(encoding='utf-8'))
        script.on('message', lambda message, data: print(json.dumps(message, ensure_ascii=False), flush=True))
        script.load()
        exports = script.exports_sync
        status = exports.status()
        print(json.dumps(status, ensure_ascii=False), flush=True)
        if not status.get('ready'):
            return 2
        lock = threading.Lock()

        def search(payload):
            payload.setdefault('timeoutMs', args.timeout_ms)
            with lock:
                result = exports.image_search(payload)
                stamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
                path = args.output_dir / ('result_' + stamp + '.json')
                path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
            gateways = result.get('gatewayResponses') or []
            print(json.dumps({'file': str(path), 'success': result.get('success', False),
                              'outcome': result.get('outcome'),
                              'gatewayRet': gateways[-1].get('ret') if gateways else None,
                              'retCode': (result.get('response') or {}).get('retCode'),
                              'error': result.get('error'), 'message': result.get('message')},
                             ensure_ascii=False), flush=True)
            return result

        if not args.serve:
            payload = {'imageUrl': args.image_url} if args.image_url else {
                'imageBase64': base64.b64encode(args.image.read_bytes()).decode('ascii')}
            result = search(payload)
            return 0 if result.get('success') else 2

        class Handler(BaseHTTPRequestHandler):
            def send_json(self, value, code=200):
                raw = json.dumps(value, ensure_ascii=False).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json; charset=UTF-8')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == '/health':
                    self.send_json(exports.status())
                else:
                    self.send_json({'error': 'not found'}, 404)

            def do_POST(self):
                if self.path != '/api/image-search/business':
                    self.send_json({'error': 'not found'}, 404)
                    return
                try:
                    length = int(self.headers.get('Content-Length', 0))
                    if length <= 0 or length > 15 * 1024 * 1024:
                        self.send_json({'error': 'body must be 1..15MiB'}, 400)
                        return
                    payload = json.loads(self.rfile.read(length))
                    if not isinstance(payload, dict):
                        raise ValueError('body must be an object')
                    if payload.get('imageBase64', '').startswith('data:'):
                        payload['imageBase64'] = payload['imageBase64'].split(',', 1)[1]
                    self.send_json(search(payload))
                except (ValueError, TypeError) as error:
                    self.send_json({'error': str(error)}, 400)
                except Exception as error:
                    self.send_json({'error': str(error)}, 500)

            def log_message(self, *unused):
                pass

        print('http://127.0.0.1:%d/api/image-search/business' % args.serve, flush=True)
        ThreadingHTTPServer(('127.0.0.1', args.serve), Handler).serve_forever()
    finally:
        session.detach()


if __name__ == '__main__':
    sys.exit(main())
