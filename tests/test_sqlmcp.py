"""Tests sin SQL Server real: conexión simulada + broker real en un hilo + cliente MCP real."""

from __future__ import annotations

import json
import socket
import subprocess
import threading
import time

import pyodbc
import pytest

from sqlmcp_broker import broker, keepass, protocol, sqlclass  # noqa: E402

# ---------------------------------------------------------------- clasificador


@pytest.mark.parametrize(
    "sql, is_write",
    [
        ("SELECT * FROM t", False),
        ("select [delete], 'drop table x' from t -- insert", False),
        ("WITH c AS (SELECT 1 a) SELECT * FROM c", False),
        ("SELECT * FROM t /* nested /* */ DELETE */ ", False),
        ("SELECT * INTO nueva FROM t", True),
        ("DELETE FROM t", True),
        ("/* x */ update t set a=1", True),
        ("sp_who", True),
        ("dbo.MiProc 1", True),
        ("SELECT 1; EXEC('drop table t')", True),
        ("USE otra", True),
        ("SELECT 'it''s' ; TRUNCATE TABLE t", True),
    ],
)
def test_clasificador(sql, is_write):
    assert bool(sqlclass.write_reasons(sql)) == is_write


# ---------------------------------------------------------------- broker + MCP


class FakeCursor:
    def __init__(self, log):
        self.log, self.description, self.rowcount, self.messages, self._rows = log, None, -1, [], []

    def execute(self, sql, *params):
        self.log.append(("exec", sql, params))
        if "FAIL" in sql:
            raise pyodbc.ProgrammingError(
                "42S02",
                "[Microsoft][ODBC Driver 18 for SQL Server][SQL Server]Invalid object name 'x'. (208) (SQLExecDirectW)",
            )
        if sql.strip().upper().startswith(("SELECT", "WITH")):
            self.description = [("a",), ("b",)]
            self._rows = [(i, f"v{i}") for i in range(10)]
        else:
            self.rowcount = 3

    def fetchmany(self, n):
        return self._rows[:n]

    def nextset(self):
        return False

    def close(self):
        pass


class FakeConn:
    def __init__(self, log):
        self.log = log

    def cursor(self):
        return FakeCursor(self.log)

    def commit(self):
        self.log.append("commit")

    def rollback(self):
        self.log.append("rollback")

    def close(self):
        pass


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    from sqlmcp import server

    log: list = []
    b = broker.Broker(
        {
            "broker": {"confirm_timeout": 1},
            "connections": {
                "dev": {"server": "x", "auth": "windows"},
                "prod": {"server": "y", "auth": "windows", "write_policy": "deny"},
                "lab": {"server": "z", "auth": "windows", "write_policy": "trust"},
            },
        }
    )
    for p in b.profiles.values():
        p.conn = FakeConn(log)
    t = threading.Thread(target=b.serve, daemon=True)
    t.start()
    for _ in range(50):
        if protocol.state_file().exists():
            break
        time.sleep(0.05)
    yield b, server, log
    b.running = False
    t.join(5)


def _err(fn) -> str:
    with pytest.raises(Exception) as e:
        fn()
    return str(e.value)


def test_lectura_trunca_y_revierte(env):
    b, server, log = env
    r = json.loads(server.query("SELECT a,b FROM t", max_rows=4))
    assert r["kind"] == "read"
    assert len(r["results"][0]["rows"]) == 4 and r["results"][0]["truncated"]
    assert log[-1] == "rollback"


def test_politicas_de_escritura(env):
    b, server, log = env
    assert "solo lectura" in _err(lambda: server.query("DELETE FROM t", connection="prod"))
    assert "RECHAZÓ" in _err(lambda: server.query("DELETE FROM t"))  # nadie aprueba: timeout
    json.loads(server.query("DELETE FROM t", connection="lab"))
    assert log[-1] == "commit"
    b.trust.grant(60)
    json.loads(server.query("UPDATE t SET a=1"))
    assert log[-1] == "commit"
    b.trust.revoke()


def test_errores_limpios_y_params(env):
    b, server, log = env
    e = _err(lambda: server.query("SELECT FAIL"))
    assert "Invalid object name" in e and "Microsoft" not in e
    server.describe_table("dbo.Clientes")
    assert log[-2][2] == ("dbo", "Clientes")
    assert "no existe" in _err(lambda: server.query("SELECT 1", connection="nope"))


def test_status_no_expone_secretos(env):
    b, server, log = env
    st = json.loads(server.list_connections())
    assert {c["name"] for c in st["connections"]} == {"dev", "prod", "lab"}
    assert "keepass" not in json.dumps(st).lower()


def test_clave_de_sesion_invalida(env):
    st = json.loads(protocol.state_file().read_text())
    with socket.create_connection(("127.0.0.1", st["port"])) as s:
        protocol.client_handshake(s, b"x" * 32)
        with pytest.raises((ConnectionError, OSError)):
            protocol.send_msg(s, {"op": "status"})
            protocol.recv_msg(s)


# ---------------------------------------------------------------- keepass

KPXC = r"C:\AppsMisc\KeePassXC\keepassxc-cli.exe"


@pytest.fixture(scope="module")
def kdbx(tmp_path_factory):
    import shutil

    if not shutil.which(KPXC):
        pytest.skip("keepassxc-cli no disponible")
    path = str(tmp_path_factory.mktemp("kp") / "test.kdbx")

    def run(args, stdin):
        subprocess.run([KPXC, *args], input=stdin.encode(), check=True, capture_output=True)

    run(["db-create", "-q", "-p", path], "maestra123\nmaestra123\n")
    run(["mkdir", "-q", path, "SQL"], "maestra123\n")
    run(["add", "-q", "-u", "sa_user", "-p", path, "SQL/dev"], "maestra123\nclave!}x\nclave!}x\n")
    return path


@pytest.mark.parametrize("backend", ["pykeepass", "cli"])
def test_keepass_lee(kdbx, backend):
    kp = {"database": kdbx, "backend": backend, "cli": KPXC}
    assert keepass.read(kp, "maestra123", ["SQL/dev"]) == {"SQL/dev": ("sa_user", "clave!}x")}


def test_keepass_errores(kdbx):
    with pytest.raises(RuntimeError, match="incorrectos"):
        keepass.read({"database": kdbx}, "mala", ["SQL/dev"])
    with pytest.raises(RuntimeError, match="no existe la entrada"):
        keepass.read({"database": kdbx}, "maestra123", ["SQL/nope"])
