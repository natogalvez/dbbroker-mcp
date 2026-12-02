"""Broker <-> MCP protocol: TCP on 127.0.0.1, HMAC handshake, length-prefixed JSON messages.

JSON only (never pickle): the broker may run elevated and must not deserialize
anything that could run code coming from a non-elevated process.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
from pathlib import Path
from typing import Any

MAX_MSG = 64 * 1024 * 1024
NONCE_LEN = 32


def state_dir() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "dbbroker"


def state_file() -> Path:
    """File with port + session key. The key only allows talking to the
    broker (the same thing the MCP can already do); it holds no SQL credentials."""
    return state_dir() / "broker.json"


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return bytes(buf)


def send_msg(sock: socket.socket, obj: Any) -> None:
    data = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
    if len(data) > MAX_MSG:
        raise ValueError("message too large")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_msg(sock: socket.socket) -> Any:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_MSG:
        raise ValueError("message too large")
    return json.loads(_recv_exact(sock, n).decode("utf-8"))


def _mac(key: bytes, nonce: bytes) -> bytes:
    return hmac.new(key, nonce, hashlib.sha256).digest()


def server_handshake(sock: socket.socket, key: bytes) -> bool:
    nonce = secrets.token_bytes(NONCE_LEN)
    sock.sendall(nonce)
    answer = _recv_exact(sock, 32)
    return hmac.compare_digest(answer, _mac(key, nonce))


def client_handshake(sock: socket.socket, key: bytes) -> None:
    nonce = _recv_exact(sock, NONCE_LEN)
    sock.sendall(_mac(key, nonce))
