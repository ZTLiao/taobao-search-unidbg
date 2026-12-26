#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯服务端拍立淘识图搜索（aioquic HTTP/3 直发，完整接收商品响应）。

复用 tools/h3_image_search_http.py 的 70102 同源四头与 41 头组装；
替换 native C 客户端（body_accum 仅 4096B 且每回调清零，导致大响应截断）。
"""
import asyncio
import os
import ssl
import sys

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, StreamReset

import h3_image_search_http as plt


class H3PostClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self._stream_id = None
        self.headers = {}
        self.body = bytearray()
        self.done = asyncio.Event()
        self._req_headers = []
        self._req_body = b""

    def configure_request(self, headers, body):
        self._req_headers = headers
        self._req_body = body

    def quic_event_received(self, event):
        super().quic_event_received(event)
        if isinstance(event, HandshakeCompleted):
            self._http = H3Connection(self._quic)
        if self._http is not None:
            for h3_event in self._http.handle_event(event):
                if os.environ.get("PLT_QUIC_DEBUG"):
                    print("[QUIC-EV]", type(h3_event).__name__, str(h3_event)[:200], flush=True)
                if isinstance(h3_event, HeadersReceived):
                    for k, v in h3_event.headers:
                        if k == b":status":
                            self.headers["status"] = v.decode("ascii")
                        else:
                            self.headers[k.decode("ascii").lower()] = v.decode("utf-8", "replace")
                elif isinstance(h3_event, DataReceived):
                    self.body.extend(h3_event.data)
                    if h3_event.stream_ended:
                        self.done.set()
                elif isinstance(h3_event, StreamReset):
                    self.done.set()
            self.transmit()
        if (self._http is not None and self._stream_id is None
                and self._http.received_settings):
            self._stream_id = self._quic.get_next_available_stream_id()
            self._http.send_headers(stream_id=self._stream_id, headers=self._req_headers, end_stream=False)
            self._http.send_data(stream_id=self._stream_id, data=self._req_body, end_stream=True)
            self.transmit()


async def send_h3(url, heads, body):
    from urllib.parse import urlparse
    u = urlparse(url)
    host, port = u.hostname, u.port or 443
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    headers = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", host.encode("ascii")),
        (b":path", path.encode("ascii")),
    ]
    for k, v in heads.items():
        headers.append((k.lower().encode("ascii"), str(v).encode("utf-8")))
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                               verify_mode=ssl.CERT_NONE, server_name=host)
    async with connect(host, port, configuration=config, create_protocol=H3PostClient) as client:
        client.configure_request(headers, body)
        try:
            await asyncio.wait_for(client.done.wait(), timeout=90)
        except asyncio.TimeoutError:
            print("[PLT-QUIC] 等待响应超时", flush=True)
        return client.headers, bytes(client.body)


def main():
    image_path = sys.argv[1] if len(sys.argv) > 1 else "C:/tmp/tb_img/iphone18-pro.png"
    tag = sys.argv[2] if len(sys.argv) > 2 else "C_plt_quic_1"
    url, heads, body, t = plt.prepare(image_path)
    rheads, raw = asyncio.run(send_h3(url, heads, body))
    status = rheads.pop("status", "?")
    return plt.save_result(tag, status, rheads, raw, t, len(heads))


if __name__ == "__main__":
    sys.exit(main())
