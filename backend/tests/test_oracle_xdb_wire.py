"""Loopback protocol tests adapted from Ostorlab agent_asteroid (Apache 2.0)."""

import socket
import struct
import threading

from app.services.emerging_checks import oracle_xdb_probe as xdb


def _packet(kind: int, body: bytes) -> bytes:
    return struct.pack("!HHBBH", 8 + len(body), 0, kind, 0, 0) + body


def _read_packet(conn: socket.socket) -> tuple[int, bytes]:
    header = conn.recv(8)
    size, _, kind, _, _ = struct.unpack("!HHBBH", header)
    body = bytearray()
    while len(body) < size - 8:
        body.extend(conn.recv(size - 8 - len(body)))
    return kind, bytes(body)


def _serve_once(handler):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        try:
            with listener:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(2)
                    handler(conn)
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, thread


def test_tns_probe_confirms_xdb_without_exploit_header():
    requests = []

    def handler(conn):
        kind, body = _read_packet(conn)
        assert kind == xdb.TNS_CONNECT
        assert b"SERVICE_NAME=FREEXDB" in body
        conn.sendall(_packet(xdb.TNS_ACCEPT, b"\x01\x39\x08\x41" + b"\x00" * 20))
        kind, body = _read_packet(conn)
        assert kind == xdb.TNS_DATA
        requests.append(body[2:])
        response = (b"HTTP/1.1 401 Unauthorized\r\nServer: Oracle XML DB/Oracle Database\r\n"
                    b'WWW-Authenticate: Basic realm="XDB"\r\nContent-Length: 0\r\n\r\n')
        conn.sendall(xdb.build_tns_data_packet(response))

    port, thread = _serve_once(handler)
    result = xdb.probe_tns("127.0.0.1", port, services=("FREEXDB",), deadline_seconds=3)
    thread.join(timeout=3)
    assert result is not None
    assert result.vector == "tns_http"
    assert result.service_name == "FREEXDB"
    assert requests == [f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()]
    assert b"Authorization" not in requests[0]


def test_non_tns_service_is_inconclusive():
    def handler(conn):
        _read_packet(conn)
        conn.sendall(b"SSH-2.0-OpenSSH\r\n")

    port, thread = _serve_once(handler)
    result = xdb.probe_tns("127.0.0.1", port, services=("FREEXDB",), deadline_seconds=3)
    thread.join(timeout=3)
    assert result is None
