"""Tests without a real SQL Server: fake connection + real broker in a thread + real MCP client."""

from __future__ import annotations

import json
import socket
import subprocess
import threading
import time

import pyodbc
import pytest

from sqlmcp_broker import broker, protocol, sqlclass, vault  # noqa: E402

# ---------------------------------------------------------------- classifier


@pytest.mark.parametrize(
    "sql, is_write",
    [
        ("SELECT * FROM t", False),
        ("select [delete], 'drop table x' from t -- insert", False),
        ("WITH c AS (SELECT 1 a) SELECT * FROM c", False),
        ("SELECT * FROM t /* nested /* */ DELETE */ ", False),
        ("SELECT * INTO new_table FROM t", True),
        ("DELETE FROM t", True),
        ("/* x */ update t set a=1", True),
        ("sp_who", True),
        ("dbo.MyProc 1", True),
        ("SELECT 1; EXEC('drop table t')", True),
        ("USE other_db", True),
        ("SELECT 'it''s' ; TRUNCATE TABLE t", True),
    ],
)
def test_classifier(sql, is_write):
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
            # per-connection settings from the config; connection data comes from the vault
            "connections": {"prod": {"write_policy": "deny"}, "lab": {"write_policy": "trust"}},
        }
    )
    for name in ("dev", "prod", "lab"):
        b.add_profile(vault.ConnSpec(name=name, server="srv-secret", database="db")).conn = FakeConn(log)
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


def test_read_truncates_and_rolls_back(env):
    b, server, log = env
    r = json.loads(server.query("SELECT a,b FROM t", max_rows=4))
    assert r["kind"] == "read"
    assert len(r["results"][0]["rows"]) == 4 and r["results"][0]["truncated"]
    assert log[-1] == "rollback"


def test_write_policies(env):
    b, server, log = env
    assert "read-only" in _err(lambda: server.query("DELETE FROM t", connection="prod"))
    assert "REJECTED" in _err(lambda: server.query("DELETE FROM t"))  # nobody approves: timeout
    json.loads(server.query("DELETE FROM t", connection="lab"))
    assert log[-1] == "commit"
    b.trust.grant(60)
    json.loads(server.query("UPDATE t SET a=1"))
    assert log[-1] == "commit"
    b.trust.revoke()


def test_clean_errors_and_params(env):
    b, server, log = env
    e = _err(lambda: server.query("SELECT FAIL"))
    assert "Invalid object name" in e and "Microsoft" not in e
    server.describe_table("dbo.Customers")
    assert log[-2][2] == ("dbo", "Customers")
    assert "does not exist" in _err(lambda: server.query("SELECT 1", connection="nope"))


def test_status_hides_secrets(env):
    b, server, log = env
    st = json.loads(server.list_connections())
    assert {c["name"] for c in st["connections"]} == {"dev", "prod", "lab"}
    assert "srv-secret" not in json.dumps(st)  # the server lives in the vault and is not exposed


def test_invalid_session_key(env):
    st = json.loads(protocol.state_file().read_text())
    with socket.create_connection(("127.0.0.1", st["port"])) as s:
        protocol.client_handshake(s, b"x" * 32)
        with pytest.raises((ConnectionError, OSError)):
            protocol.send_msg(s, {"op": "status"})
            protocol.recv_msg(s)


# ---------------------------------------------------------------- vault


def test_connection_string_adonet_and_odbc():
    s = vault.parse_connection_string(
        "dev",
        "Data Source=tcp:srv\\INST,1444;Initial Catalog=Sales;User Id=app;Password={p;a}}ss};"
        "TrustServerCertificate=True;Encrypt=False;MultipleActiveResultSets=true;Application Intent=ReadOnly",
    )
    assert (s.server, s.port, s.database, s.user, s.password) == ("srv\\INST", 1444, "Sales", "app", "p;a}ss")
    assert s.trust_server_certificate and not s.encrypt
    assert s.options == "ApplicationIntent=ReadOnly"
    o = vault.parse_connection_string("x", "DRIVER={ODBC Driver 18 for SQL Server};SERVER=h;UID=u;PWD='it''s'")
    assert (o.server, o.user, o.password) == ("h", "u", "it's")
    w = vault.parse_connection_string("w", "Server=h;Integrated Security=SSPI")
    assert w.auth == "windows"


def test_import_toml_and_validation():
    specs = vault.parse_import(
        """
[connections.dev]
server = 'srv'
port = 1433
database = 'db'
user = 'u'
password = 'p'

[connections.prod]
connection_string = 'Server=s2;Database=d2;UID=u2;PWD=p2'
"""
    )
    assert [(s.name, s.server, s.port, s.user) for s in specs] == [("dev", "srv", 1433, "u"), ("prod", "s2", None, "u2")]
    with pytest.raises(ValueError, match="not supported"):
        vault.parse_import("[connections.x]\ntype='postgres'\nserver='s'\nuser='u'")
    with pytest.raises(ValueError, match="missing server"):
        vault.parse_import("[connections.x]\nuser='u'")


def test_vault_create_read_and_key_file(tmp_path):
    loc = vault.VaultLocation(tmp_path / "v.kdbx", tmp_path / "v.keyx", "insecure")
    db, created = vault.open_or_create(loc)
    assert created and loc.key_file.stat().st_size == 32
    for spec in vault.parse_import(
        "[connections.dev]\nserver='srv'\nport=1444\ndatabase='db'\nuser='u'\npassword='p!}'\n"
        "trust_server_certificate=true\noptions='ApplicationIntent=ReadOnly'\n"
        "[connections.prod]\nserver='s2'\nuser='u2'\npassword='p2'\n"
    ):
        vault.store(db, spec)
    db.save()
    got = vault.read(loc)
    assert set(got) == {"dev", "prod"}
    d = got["dev"]
    assert (d.server, d.port, d.database, d.user, d.password) == ("srv", 1444, "db", "u", "p!}")
    assert d.trust_server_certificate and d.encrypt and d.options == "ApplicationIntent=ReadOnly"
    assert set(vault.read(loc, names=["prod"])) == {"prod"}
    with pytest.raises(RuntimeError, match="does not contain the connections"):
        vault.read(loc, names=["nope"])
    # a different key file does not open the vault
    other = tmp_path / "other.keyx"
    other.write_bytes(b"\1" * 32)
    with pytest.raises(RuntimeError, match="wrong key file"):
        vault.read(vault.VaultLocation(loc.kdbx, other, "insecure"))
    # the broker builds the ODBC connection string from the vault
    cs = broker.Profile(d, {}, {}).connection_string(d.user, d.password)
    assert "SERVER={srv,1444}" in cs and "PWD={p!}}}" in cs and "ApplicationIntent={ReadOnly}" in cs


KPXC = r"C:\AppsMisc\KeePassXC\keepassxc-cli.exe"


def test_vault_compatible_with_keepassxc(tmp_path):
    import shutil

    if not shutil.which(KPXC):
        pytest.skip("keepassxc-cli not available")
    loc = vault.VaultLocation(tmp_path / "v.kdbx", tmp_path / "v.keyx", "insecure")
    db, _ = vault.open_or_create(loc)
    vault.store(db, vault.ConnSpec(name="dev", server="s", user="u", password="p"))
    db.save()
    r = subprocess.run([KPXC, "ls", "-q", "--no-password", "-k", str(loc.key_file), str(loc.kdbx)],
                       capture_output=True, text=True)
    assert r.returncode == 0 and "dev" in r.stdout


def test_shred_deletes(tmp_path):
    f = tmp_path / "connections.toml"
    f.write_text("password = 'x'")
    vault.shred(f)
    assert not f.exists()


def test_editor_bare_connection_string_and_toml():
    from sqlmcp_broker import editor

    t = editor.TEMPLATE + "Server=h,1500;Database=d;User Id=u;Password=p;TrustServerCertificate=yes\n"
    [s] = editor.parse_editor_text(t, "prod")
    assert (s.name, s.server, s.port, s.user, s.password, s.trust_server_certificate) == ("prod", "h", 1500, "u", "p", True)
    specs = editor.parse_editor_text(editor.TEMPLATE + "[connections.a]\nserver='x'\nuser='u'\npassword='p'\n", "ignored")
    assert [s.name for s in specs] == ["a"]
    with pytest.raises(ValueError, match="didn.t enter any connection"):
        editor.parse_editor_text(editor.TEMPLATE, "dev")
    with pytest.raises(ValueError, match="connection name"):
        editor.parse_editor_text("Server=h;UID=u;PWD=p", "  ")
    # without [connections.x]: uses the name from the top field
    cs = "Server=127.0.0.1,14333;Database=Tests;User Id=u;Password=p;TrustServerCertificate=True"
    for text in (f"connection_string = '{cs}'", f"'{cs}'", cs, "server = 'h'\nport = 1500\nuser = 'u'\npassword = 'p'"):
        [s] = editor.parse_editor_text(editor.TEMPLATE + text, "dev")
        assert s.name == "dev" and s.user == "u" and s.password == "p"
    [s] = editor.parse_editor_text(f"connection_string = '{cs}'", "dev")
    assert (s.server, s.port, s.database, s.trust_server_certificate) == ("127.0.0.1", 14333, "Tests", True)
    [s] = editor.parse_editor_text("Server=1.2.3.4,1433;UID=u;PWD=p", "x")  # starts with a digit but is not TOML
    assert (s.server, s.port) == ("1.2.3.4", 1433)


def test_vault_registry(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "REGISTRY", tmp_path / "vaults.json")
    monkeypatch.setattr(vault, "vault_dir", lambda mode: tmp_path / mode)
    ins = vault.VaultLocation(tmp_path / "insecure" / "a.kdbx", tmp_path / "insecure" / "a.keyx", "insecure")
    db, _ = vault.open_or_create(ins)
    db.save()
    vault.register(ins, "a", ["dev", "prod"])
    vault.register(vault.VaultLocation(tmp_path / "secure" / "s.kdbx", None, "secure"), "s", ["x"])
    (tmp_path / "insecure" / "orphan.kdbx").write_bytes(b"")  # on disk but not registered
    rows = {r["name"]: r for r in vault.list_vaults(elevated=False)}
    assert rows["a"]["status"] == "ok" and rows["a"]["connections"] == ["dev", "prod"]
    assert rows["s"]["status"] == "missing"  # not elevated and no secure folder
    assert rows["orphan"]["status"] == "unregistered"
    ins.kdbx.unlink()
    assert {r["name"]: r for r in vault.list_vaults(elevated=False)}["a"]["status"] == "missing"
    assert all("path" not in r for r in vault.list_vaults(elevated=False))
    assert "path" not in vault.REGISTRY.read_text()
