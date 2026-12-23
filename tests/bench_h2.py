#!/usr/bin/env python3
"""Compare two ronfire builds over local TLS HTTP/2.

Starts each binary on its own loopback port with an ephemeral self-signed
certificate and a small static file, then drives concurrent multiplexed GETs
from a stdlib-only HTTP/2 client. Every response status and body is verified.
Requires Python 3 and the `openssl` command (already used by the docs/smoke
setup); no third-party Python packages are needed.

Usage:
  python3 tests/bench_h2.py BUILD_A BUILD_B [options]
"""

import argparse
import asyncio
import json
import math
import os
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


class BenchError(Exception):
    """A benchmark setup, protocol, or verification failure."""


# HTTP/2 frame types and flags.
FRAME_DATA = 0
FRAME_HEADERS = 1
FRAME_PRIORITY = 2
FRAME_RST_STREAM = 3
FRAME_SETTINGS = 4
FRAME_PUSH_PROMISE = 5
FRAME_PING = 6
FRAME_GOAWAY = 7
FRAME_WINDOW_UPDATE = 8
FRAME_CONTINUATION = 9

FLAG_END_STREAM = 0x1
FLAG_ACK = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
REQUEST_PATH = "/small.bin"
MISSING_PATH = "/missing"
MISSING_BODY = b"<h1>404 Not Found</h1>"
WINDOW_UPDATE_THRESHOLD = 32768


def pack_frame(frame_type, flags, stream_id, payload=b""):
    """Serialize one HTTP/2 frame."""
    length = len(payload)
    header = bytes((
        (length >> 16) & 0xff,
        (length >> 8) & 0xff,
        length & 0xff,
        frame_type,
        flags,
    )) + (stream_id & 0x7fffffff).to_bytes(4, "big")
    return header + payload


def encode_int(value, prefix_bits, first_mask):
    """Encode an HPACK integer with the given prefix size."""
    mask = (1 << prefix_bits) - 1
    if value < mask:
        return bytes((first_mask | value,))
    out = bytearray((first_mask | mask,))
    value -= mask
    while value >= 128:
        out.append((value & 0x7f) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def encode_string(value):
    """Encode a raw (non-Huffman) HPACK string literal."""
    return encode_int(len(value), 7, 0x00) + value


def encode_request_block(path, authority="localhost"):
    """Encode a GET request header block using indexed and literal fields."""
    block = bytearray()
    block.append(0x82)  # indexed :method GET
    block.append(0x87)  # indexed :scheme https
    block += encode_int(4, 4, 0x00)  # literal, indexed name :path
    block += encode_string(path.encode("ascii"))
    block += encode_int(1, 4, 0x00)  # literal, indexed name :authority
    block += encode_string(authority.encode("ascii"))
    return bytes(block)


# RFC 7541 Appendix A static table (one-based on the wire).
STATIC_TABLE = (
    (":authority", ""), (":method", "GET"), (":method", "POST"),
    (":path", "/"), (":path", "/index.html"), (":scheme", "http"),
    (":scheme", "https"), (":status", "200"), (":status", "204"),
    (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"), ("accept-language", ""),
    ("accept-ranges", ""), ("accept", ""),
    ("access-control-allow-origin", ""), ("age", ""), ("allow", ""),
    ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""),
    ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""),
    ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""),
    ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
    ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""),
    ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("max-forwards", ""),
    ("proxy-authenticate", ""), ("proxy-authorization", ""),
    ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""),
    ("server", ""), ("set-cookie", ""),
    ("strict-transport-security", ""), ("transfer-encoding", ""),
    ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
)

# RFC 7541 Appendix B Huffman codes (symbol 0..255 plus EOS at 256).
HUFFMAN_CODES = (
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28),
    (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24),
    (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28),
    (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28),
    (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10),
    (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8),
    (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5),
    (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6),
    (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13),
    (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7),
    (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7),
    (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7),
    (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14),
    (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6),
    (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6),
    (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7), (0x2c, 6),
    (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11),
    (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22),
    (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22),
    (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24),
    (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22),
    (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22),
    (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22),
    (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23),
    (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20),
    (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22),
    (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20),
    (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27),
    (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27),
    (0xfffff2, 24), (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20),
    (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21),
    (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25),
    (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27),
    (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28),
    (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27),
    (0x3ffffee, 26), (0x3fffffff, 30),
)


def _build_huffman_tree():
    nodes = [[-1, -1]]
    symbols = [-1]
    for symbol, (code, bits) in enumerate(HUFFMAN_CODES):
        node = 0
        for shift in range(bits - 1, -1, -1):
            bit = (code >> shift) & 1
            child = nodes[node][bit]
            if child < 0:
                child = len(nodes)
                nodes[node][bit] = child
                nodes.append([-1, -1])
                symbols.append(-1)
            node = child
        symbols[node] = symbol
    return nodes, symbols


HUFFMAN_TREE, HUFFMAN_SYMBOLS = _build_huffman_tree()


def decode_huffman(data):
    """Decode one RFC 7541 Huffman string with padding validation."""
    out = bytearray()
    node = 0
    tail_bits = 0
    tail_value = 0
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            nxt = HUFFMAN_TREE[node][bit]
            if nxt < 0:
                raise BenchError("invalid HPACK Huffman code")
            node = nxt
            tail_bits += 1
            tail_value = (tail_value << 1) | bit
            symbol = HUFFMAN_SYMBOLS[node]
            if symbol >= 0:
                if symbol == 256:
                    raise BenchError("HPACK Huffman EOS symbol")
                out.append(symbol)
                node = 0
                tail_bits = 0
                tail_value = 0
    if node != 0:
        if tail_bits > 7 or tail_value != (1 << tail_bits) - 1:
            raise BenchError("invalid HPACK Huffman padding")
    return bytes(out)


def decode_int(data, pos, prefix_bits):
    """Decode an HPACK prefixed integer, returning (value, new_pos)."""
    if pos >= len(data):
        raise BenchError("truncated HPACK integer")
    mask = (1 << prefix_bits) - 1
    value = data[pos] & mask
    pos += 1
    if value < mask:
        return value, pos
    shift = 0
    while True:
        if pos >= len(data):
            raise BenchError("truncated HPACK integer")
        byte = data[pos]
        pos += 1
        value += (byte & 0x7f) << shift
        shift += 7
        if not (byte & 0x80):
            return value, pos
        if shift > 56:
            raise BenchError("HPACK integer overflow")


def decode_string(data, pos):
    """Decode one HPACK string literal, returning (bytes, new_pos)."""
    if pos >= len(data):
        raise BenchError("truncated HPACK string")
    huffman = bool(data[pos] & 0x80)
    length, pos = decode_int(data, pos, 7)
    if pos + length > len(data):
        raise BenchError("truncated HPACK string bytes")
    raw = bytes(data[pos:pos + length])
    pos += length
    if huffman:
        raw = decode_huffman(raw)
    return raw, pos


class HpackDecoder:
    """HPACK decoder covering static/dynamic tables and Huffman strings."""

    def __init__(self):
        self.dynamic = []
        self.dynamic_size = 0
        self.max_dynamic_size = 4096

    def _evict(self):
        while self.dynamic_size > self.max_dynamic_size and self.dynamic:
            name, value = self.dynamic.pop()
            self.dynamic_size -= len(name) + len(value) + 32

    def _insert(self, name, value):
        size = len(name) + len(value) + 32
        if size > self.max_dynamic_size:
            self.dynamic.clear()
            self.dynamic_size = 0
            return
        self.dynamic.insert(0, (name, value))
        self.dynamic_size += size
        self._evict()

    def _resolve(self, index):
        if index == 0:
            raise BenchError("HPACK index zero")
        if index <= len(STATIC_TABLE):
            name, value = STATIC_TABLE[index - 1]
            return name.encode("latin1"), value.encode("latin1")
        dynamic_index = index - len(STATIC_TABLE) - 1
        if dynamic_index >= len(self.dynamic):
            raise BenchError(f"HPACK index {index} out of range")
        return self.dynamic[dynamic_index]

    def decode(self, block):
        headers = []
        pos = 0
        saw_field = False
        while pos < len(block):
            first = block[pos]
            if first & 0x80:
                index, pos = decode_int(block, pos, 7)
                name, value = self._resolve(index)
                headers.append((name.decode("latin1"), value.decode("latin1")))
                saw_field = True
            elif (first & 0xc0) == 0x40:
                index, pos = decode_int(block, pos, 6)
                if index == 0:
                    name, pos = decode_string(block, pos)
                else:
                    name, _ = self._resolve(index)
                value, pos = decode_string(block, pos)
                self._insert(name, value)
                headers.append((name.decode("latin1"), value.decode("latin1")))
                saw_field = True
            elif (first & 0xe0) == 0x20:
                if saw_field:
                    raise BenchError("HPACK size update after a field")
                size, pos = decode_int(block, pos, 5)
                self.max_dynamic_size = size
                self._evict()
            else:
                index, pos = decode_int(block, pos, 4)
                if index == 0:
                    name, pos = decode_string(block, pos)
                else:
                    name, _ = self._resolve(index)
                value, pos = decode_string(block, pos)
                headers.append((name.decode("latin1"), value.decode("latin1")))
                saw_field = True
        return headers


class StreamState:
    __slots__ = ("stream_id", "started", "status", "headers", "body",
                 "flow_consumed")

    def __init__(self, stream_id, started):
        self.stream_id = stream_id
        self.started = started
        self.status = None
        self.headers = []
        self.body = bytearray()
        self.flow_consumed = 0


class H2Session:
    """One TLS HTTP/2 connection with multiplexed request streams."""

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.decoder = HpackDecoder()
        self.streams = {}
        self._header_stream = None
        self._header_buf = bytearray()
        self._header_end_stream = False
        self._flow_consumed = 0

    async def start(self):
        self.writer.write(CLIENT_PREFACE + pack_frame(FRAME_SETTINGS, 0, 0))
        await self.writer.drain()

    def request(self, stream_id, block):
        if stream_id in self.streams:
            raise BenchError(f"duplicate stream id {stream_id}")
        started = asyncio.get_running_loop().time()
        self.streams[stream_id] = StreamState(stream_id, started)
        self.writer.write(pack_frame(
            FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id, block))

    async def _read_frame(self):
        header = await self.reader.readexactly(9)
        length = (header[0] << 16) | (header[1] << 8) | header[2]
        frame_type = header[3]
        flags = header[4]
        stream_id = int.from_bytes(header[5:9], "big") & 0x7fffffff
        if length:
            payload = await self.reader.readexactly(length)
        else:
            payload = b""
        return frame_type, flags, stream_id, payload

    def _complete(self, stream_id):
        return self.streams.pop(stream_id)

    def _finish_headers(self):
        stream_id = self._header_stream
        block = bytes(self._header_buf)
        end_stream = self._header_end_stream
        self._header_stream = None
        self._header_buf.clear()
        self._header_end_stream = False
        headers = self.decoder.decode(block)
        status = None
        for name, value in headers:
            if name == ":status":
                status = value
                break
        if status is None or not status.isdigit():
            raise BenchError(
                f"stream {stream_id} response missing valid :status")
        stream = self.streams.get(stream_id)
        if stream is None:
            raise BenchError(f"HEADERS for unknown stream {stream_id}")
        stream.status = int(status)
        stream.headers = headers
        if end_stream:
            return [self._complete(stream_id)]
        return []

    def _account_flow(self, stream_id, amount, stream):
        if amount <= 0:
            return
        self._flow_consumed += amount
        if self._flow_consumed >= WINDOW_UPDATE_THRESHOLD:
            self.writer.write(pack_frame(
                FRAME_WINDOW_UPDATE, 0, 0,
                self._flow_consumed.to_bytes(4, "big")))
            self._flow_consumed = 0
        stream.flow_consumed += amount
        if stream.flow_consumed >= WINDOW_UPDATE_THRESHOLD:
            self.writer.write(pack_frame(
                FRAME_WINDOW_UPDATE, 0, stream_id,
                stream.flow_consumed.to_bytes(4, "big")))
            stream.flow_consumed = 0

    async def pump_one(self):
        """Read and handle one frame, returning completed streams."""
        frame_type, flags, stream_id, payload = await self._read_frame()
        if frame_type == FRAME_SETTINGS:
            if not (flags & FLAG_ACK):
                if len(payload) % 6 != 0:
                    raise BenchError("malformed SETTINGS frame")
                self.writer.write(pack_frame(FRAME_SETTINGS, FLAG_ACK, 0))
            return []
        if frame_type == FRAME_PING:
            if not (flags & FLAG_ACK):
                self.writer.write(pack_frame(FRAME_PING, FLAG_ACK, 0, payload))
            return []
        if frame_type == FRAME_GOAWAY:
            if len(payload) < 8:
                raise BenchError("malformed GOAWAY frame")
            last_stream = int.from_bytes(payload[:4], "big") & 0x7fffffff
            error_code = int.from_bytes(payload[4:8], "big")
            raise BenchError(
                f"server sent GOAWAY (last stream {last_stream}, "
                f"error {error_code})")
        if frame_type == FRAME_RST_STREAM:
            error_code = (int.from_bytes(payload[:4], "big")
                          if len(payload) == 4 else None)
            raise BenchError(
                f"server reset stream {stream_id} (error {error_code})")
        if frame_type == FRAME_WINDOW_UPDATE:
            return []
        if frame_type == FRAME_DATA:
            if stream_id == 0:
                raise BenchError("DATA frame on stream zero")
            stream = self.streams.get(stream_id)
            if stream is None:
                raise BenchError(f"DATA for unknown stream {stream_id}")
            data = payload
            if flags & FLAG_PADDED:
                if not payload:
                    raise BenchError("padded DATA without pad length")
                padding = payload[0]
                if padding > len(payload) - 1:
                    raise BenchError("DATA padding exceeds payload")
                data = payload[1:len(payload) - padding]
            stream.body += data
            self._account_flow(stream_id, len(payload), stream)
            if flags & FLAG_END_STREAM:
                return [self._complete(stream_id)]
            return []
        if frame_type == FRAME_HEADERS:
            if self._header_stream is not None:
                raise BenchError("HEADERS interrupted CONTINUATION")
            if stream_id == 0:
                raise BenchError("HEADERS frame on stream zero")
            offset = 0
            padding = 0
            if flags & FLAG_PADDED:
                if not payload:
                    raise BenchError("padded HEADERS without pad length")
                padding = payload[0]
                offset = 1
                if padding > len(payload) - offset:
                    raise BenchError("HEADERS padding exceeds payload")
            if flags & FLAG_PRIORITY:
                if len(payload) - offset < 5:
                    raise BenchError("truncated HEADERS priority")
                offset += 5
            if offset > len(payload) - padding:
                raise BenchError("truncated HEADERS payload")
            end = len(payload) - padding
            self._header_stream = stream_id
            self._header_buf = bytearray(payload[offset:end])
            self._header_end_stream = bool(flags & FLAG_END_STREAM)
            if flags & FLAG_END_HEADERS:
                return self._finish_headers()
            return []
        if frame_type == FRAME_CONTINUATION:
            if self._header_stream != stream_id:
                raise BenchError("unexpected CONTINUATION frame")
            self._header_buf.extend(payload)
            if flags & FLAG_END_HEADERS:
                return self._finish_headers()
            return []
        if frame_type == FRAME_PUSH_PROMISE:
            raise BenchError("server sent PUSH_PROMISE")
        # PRIORITY and unknown frame types are ignored.
        return []

    async def close(self):
        writer = self.writer
        self.writer = None
        if writer is None:
            return
        try:
            writer.close()
        except Exception:
            pass
        try:
            await asyncio.wait_for(writer.wait_closed(), 2.0)
        except Exception:
            pass


async def open_session(host, port, ssl_context):
    reader, writer = await asyncio.open_connection(
        host, port, ssl=ssl_context, server_hostname="localhost")
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        selected = (ssl_object.selected_alpn_protocol()
                    if ssl_object is not None else None)
        if selected != "h2":
            raise BenchError(f"expected ALPN h2, negotiated {selected!r}")
        session = H2Session(reader, writer)
        await session.start()
        return session
    except BaseException:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2.0)
        except Exception:
            pass
        raise


def verify_stream(stream, expected_status, expected_body, context):
    if stream.status != expected_status:
        raise BenchError(
            f"{context}: stream {stream.stream_id} status {stream.status}, "
            f"expected {expected_status}")
    body = bytes(stream.body)
    if body != expected_body:
        raise BenchError(
            f"{context}: stream {stream.stream_id} body mismatch "
            f"({len(body)} bytes, expected {len(expected_body)}): "
            f"{body[:80]!r}")


async def preflight(host, port, ssl_context, expected_body):
    """Check multiplexed 200 and 404 responses before measuring."""
    session = await open_session(host, port, ssl_context)
    try:
        session.request(1, encode_request_block(REQUEST_PATH))
        session.request(3, encode_request_block(MISSING_PATH))
        done = {}
        while len(done) < 2:
            for stream in await session.pump_one():
                done[stream.stream_id] = stream
        verify_stream(done[1], 200, expected_body, "preflight /small.bin")
        verify_stream(done[3], 404, MISSING_BODY, "preflight /missing")
        await session.writer.drain()
    finally:
        await session.close()


async def load_connection(host, port, ssl_context, block, expected_body,
                          streams, deadline, context):
    session = await open_session(host, port, ssl_context)
    latencies = []
    next_stream_id = 1
    loop = asyncio.get_running_loop()
    try:
        while len(session.streams) < streams and loop.time() < deadline:
            session.request(next_stream_id, block)
            next_stream_id += 2
        while session.streams:
            completed = await session.pump_one()
            now = loop.time()
            for stream in completed:
                verify_stream(stream, 200, expected_body, context)
                latencies.append((now - stream.started) * 1000.0)
            while len(session.streams) < streams and loop.time() < deadline:
                session.request(next_stream_id, block)
                next_stream_id += 2
            transport = session.writer.transport
            if transport is not None and transport.get_write_buffer_size() > 65536:
                await session.writer.drain()
        await session.writer.drain()
    finally:
        await session.close()
    return latencies


async def run_load(server, ssl_context, body, connections, streams, duration,
                   context):
    loop = asyncio.get_running_loop()
    block = encode_request_block(REQUEST_PATH)
    start = loop.time()
    deadline = start + duration
    tasks = [
        asyncio.create_task(load_connection(
            "127.0.0.1", server.port, ssl_context, block, body,
            streams, deadline, context))
        for _ in range(connections)
    ]
    try:
        per_connection = await asyncio.wait_for(
            asyncio.gather(*tasks), timeout=duration + 20.0)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    elapsed = loop.time() - start
    latencies = [value for values in per_connection for value in values]
    if not latencies:
        raise BenchError(f"{context}: no responses completed")
    latencies.sort()
    total = len(latencies)
    return {
        "requests": total,
        "rps": total / elapsed if elapsed > 0 else 0.0,
        "p50_ms": percentile(latencies, 0.50),
        "p99_ms": percentile(latencies, 0.99),
    }


def percentile(sorted_values, fraction):
    index = int(math.ceil(fraction * len(sorted_values))) - 1
    index = max(0, min(len(sorted_values) - 1, index))
    return sorted_values[index]


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_body(size):
    pattern = b"ronfire-http2-bench: 0123456789abcdef\n"
    if size <= 0:
        return b""
    repeats = (size + len(pattern) - 1) // len(pattern)
    return (pattern * repeats)[:size]


def generate_certificate(cert_path, key_path):
    command = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", "365", "-keyout", str(key_path), "-out", str(cert_path),
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]
    try:
        result = subprocess.run(
            command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            text=True)
    except FileNotFoundError as exc:
        raise BenchError(
            "openssl command is required to create the local TLS certificate"
        ) from exc
    if result.returncode != 0:
        raise BenchError(
            f"openssl failed to create certificate: {result.stderr.strip()}")


class Server:
    """One ronfire process serving a temp static root over TLS."""

    def __init__(self, binary, root, cert, key, config, log_path):
        self.binary = binary
        self.root = root
        self.cert = cert
        self.key = key
        self.config = config
        self.log_path = log_path
        self.proc = None
        self.log_file = None
        self.port = None

    def start(self):
        self.port = free_port()
        self.log_file = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(self.binary), "--port", str(self.port),
             "--tls-cert", str(self.cert), "--tls-key", str(self.key),
             "--root", str(self.root), "--config", str(self.config)],
            stdin=subprocess.DEVNULL, stdout=self.log_file,
            stderr=subprocess.STDOUT)

    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5.0)
            self.proc = None
        if self.log_file is not None:
            try:
                self.log_file.close()
            except OSError:
                pass
            self.log_file = None

    def log_tail(self, max_bytes=4000):
        try:
            with open(self.log_path, "rb") as log:
                log.seek(0, os.SEEK_END)
                size = log.tell()
                log.seek(max(0, size - max_bytes))
                data = log.read()
            return data.decode("utf-8", "replace")
        except OSError:
            return ""


async def wait_ready(server, ssl_context, body, timeout=5.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    last_error = None
    while loop.time() < deadline:
        if server.proc is None or server.proc.poll() is not None:
            code = None if server.proc is None else server.proc.returncode
            raise BenchError(f"server exited during startup (code {code})")
        try:
            await asyncio.wait_for(
                preflight("127.0.0.1", server.port, ssl_context, body), 3.0)
            return
        except BenchError:
            raise
        except (OSError, EOFError, TimeoutError) as exc:
            last_error = exc
            await asyncio.sleep(0.02)
    raise BenchError(
        f"server did not become ready within {timeout:.1f}s: {last_error}")


def resolve_build(path_text):
    path = Path(path_text).expanduser().resolve()
    if not path.is_file():
        raise BenchError(f"build not found: {path_text}")
    if not os.access(path, os.X_OK):
        raise BenchError(f"build is not executable: {path_text}")
    return path


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Compare two ronfire builds over local TLS HTTP/2.")
    parser.add_argument("build_a", help="first ronfire binary (A)")
    parser.add_argument("build_b", help="second ronfire binary (B)")
    parser.add_argument("--connections", type=int, default=2,
                        help="parallel TLS connections (default: 2)")
    parser.add_argument("--streams", type=int, default=16,
                        help="concurrent streams per connection (default: 16, max: 100)")
    parser.add_argument("--duration", type=float, default=2.0,
                        help="measured seconds per round (default: 2)")
    parser.add_argument("--warmup", type=float, default=0.5,
                        help="discarded warmup seconds per build (default: 0.5)")
    parser.add_argument("--rounds", type=int, default=3,
                        help="measured rounds, alternating A/B order (default: 3)")
    parser.add_argument("--body-bytes", type=int, default=1024,
                        help="small static response size in bytes (default: 1024)")
    parser.add_argument("--json", action="store_true",
                        help="print machine-readable JSON")
    args = parser.parse_args(argv)
    if args.connections < 1:
        parser.error("--connections must be at least 1")
    if not 1 <= args.streams <= 100:
        parser.error("--streams must be between 1 and 100")
    if args.duration <= 0:
        parser.error("--duration must be positive")
    if args.warmup < 0:
        parser.error("--warmup cannot be negative")
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if args.body_bytes < 1:
        parser.error("--body-bytes must be positive")
    return args


def main(argv=None):
    args = parse_args(argv)
    servers = []
    try:
        build_a = resolve_build(args.build_a)
        build_b = resolve_build(args.build_b)
        body = make_body(args.body_bytes)
        with tempfile.TemporaryDirectory(prefix="ronfire-h2bench-") as temp:
            temp_path = Path(temp)
            root = temp_path / "root"
            root.mkdir()
            (root / "small.bin").write_bytes(body)
            config = temp_path / "ronfire.conf"
            config.write_text("")
            cert = temp_path / "cert.pem"
            key = temp_path / "key.pem"
            generate_certificate(cert, key)
            ssl_context = ssl.create_default_context(cafile=str(cert))
            ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_context.set_alpn_protocols(["h2"])

            server_a = Server(build_a, root, cert, key, config,
                              temp_path / "a.log")
            server_b = Server(build_b, root, cert, key, config,
                              temp_path / "b.log")
            servers = [server_a, server_b]

            async def run_all():
                server_a.start()
                await wait_ready(server_a, ssl_context, body)
                server_b.start()
                await wait_ready(server_b, ssl_context, body)
                if args.warmup > 0:
                    for label, server in (("A", server_a), ("B", server_b)):
                        await run_load(
                            server, ssl_context, body, args.connections,
                            args.streams, args.warmup, f"{label} warmup")
                rounds = {0: [], 1: []}
                for round_number in range(1, args.rounds + 1):
                    order = (0, 1) if round_number % 2 == 1 else (1, 0)
                    for index in order:
                        label = "AB"[index]
                        server = servers[index]
                        result = await run_load(
                            server, ssl_context, body, args.connections,
                            args.streams, args.duration,
                            f"{label} round {round_number}")
                        result["round"] = round_number
                        rounds[index].append(result)
                return rounds

            rounds = asyncio.run(run_all())

        summaries = []
        for index, label in enumerate("AB"):
            results = rounds[index]
            summary = {
                "label": label,
                "path": str(build_a if index == 0 else build_b),
                "rounds": results,
                "median_rps": statistics.median(r["rps"] for r in results),
                "median_p50_ms": statistics.median(
                    r["p50_ms"] for r in results),
                "median_p99_ms": statistics.median(
                    r["p99_ms"] for r in results),
            }
            summaries.append(summary)
        ratio = (summaries[1]["median_rps"] / summaries[0]["median_rps"]
                 if summaries[0]["median_rps"] > 0 else 0.0)
        report = {
            "config": {
                "connections": args.connections,
                "streams": args.streams,
                "duration": args.duration,
                "warmup": args.warmup,
                "rounds": args.rounds,
                "body_bytes": args.body_bytes,
                "path": REQUEST_PATH,
            },
            "builds": summaries,
            "ratio_b_over_a": ratio,
        }
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(
                f"HTTP/2 TLS benchmark: {args.body_bytes}-byte {REQUEST_PATH}, "
                f"{args.connections} conns x {args.streams} streams, "
                f"{args.duration:g}s x {args.rounds} rounds")
            print()
            for round_number in range(1, args.rounds + 1):
                parts = []
                for index, label in enumerate("AB"):
                    result = next(
                        item for item in rounds[index]
                        if item["round"] == round_number)
                    parts.append(
                        f"{label} {result['rps']:.1f} req/s "
                        f"p50={result['p50_ms']:.3f}ms "
                        f"p99={result['p99_ms']:.3f}ms "
                        f"n={result['requests']}")
                print(f"round {round_number}: " + " | ".join(parts))
            print()
            for summary in summaries:
                print(
                    f"{summary['label']} {summary['path']}: "
                    f"median {summary['median_rps']:.1f} req/s, "
                    f"p50 {summary['median_p50_ms']:.3f} ms, "
                    f"p99 {summary['median_p99_ms']:.3f} ms")
            print(f"B/A throughput: {ratio:.3f}x")
            print(
                "verified: 200 OK and exact body on every response; "
                "preflight checked 404 status/body too")
        return 0
    except BenchError as exc:
        print(f"bench_h2: error: {exc}", file=sys.stderr)
        for index, server in enumerate(servers):
            tail = server.log_tail().strip()
            if tail:
                label = "AB"[index] if index < 2 else str(index)
                print(f"--- {label} log ---\n{tail}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("bench_h2: interrupted", file=sys.stderr)
        return 130
    finally:
        for server in servers:
            server.stop()


if __name__ == "__main__":
    sys.exit(main())
