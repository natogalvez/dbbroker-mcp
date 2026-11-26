"""Protocolo broker <-> MCP: TCP en 127.0.0.1, handshake HMAC, mensajes JSON con prefijo de largo.

Solo JSON (nunca pickle): el broker puede correr elevado y no debe deserializar
nada que permita ejecutar código desde un proceso no elevado.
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
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "sqlmcp"


def state_file() -> Path:
    """Archivo con puerto + clave de sesión. La clave solo permite hablar con el
    broker (lo mismo que ya permite el MCP); no contiene credenciales de SQL."""
    return state_dir() / "broker.json"


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("conexión cerrada")
        buf += chunk
    return bytes(buf)


def send_msg(sock: socket.socket, obj: Any) -> None:
    data = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
    if len(data) > MAX_MSG:
        raise ValueError("mensaje demasiado grande")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_msg(sock: socket.socket) -> Any:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_MSG:
        raise ValueError("mensaje demasiado grande")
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
