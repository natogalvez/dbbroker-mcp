"""dbbroker: holds the database connections. Credentials never leave it.

YOU start it (start-broker.ps1), in its own elevated window, BEFORE opening Claude.
It opens the vault (.kdbx + key file), connects each connection, and discards the credentials.
After that it only answers "run this query" over 127.0.0.1.

No protocol command returns credentials, servers, or any vault data.
Writes require your approval in this window.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import decimal
import getpass
import json
import msvcrt
import os
import re
import secrets
import socket
import sys
import time
import tomllib
import uuid
from pathlib import Path
from typing import Any

import pyodbc

from . import integrity, protocol, sqlclass, vault

# broker/ folder: code, Python (.python), dependencies (.venv), uv cache and config, all inside.
BROKER_ROOT = Path(__file__).resolve().parent.parent
# broker/config/broker.toml (gitignored; the repo only ships broker.example.toml).
DEFAULT_CONFIG = BROKER_ROOT / "config" / "broker.toml"
LINK_ERRORS = ("08S01", "08001", "08003", "08004", "08007", "HYT01")
TRUST_MINUTES = 30

# ---------------------------------------------------------------- console


def _c(code: str, text: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m"


def info(msg: str) -> None:
    print(f"{_c('90', time.strftime('%H:%M:%S'))} {msg}", flush=True)


def _flush_keys() -> None:
    while msvcrt.kbhit():
        msvcrt.getwch()


def _read_key() -> str | None:
    if not msvcrt.kbhit():
        return None
    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):  # special key: discard the second code
        msvcrt.getwch()
        return None
    return ch.lower()


# ---------------------------------------------------------------- trust


class Trust:
    """Write auto-approval. Only turned on from THIS window, never through the protocol."""

    def __init__(self) -> None:
        self.until = 0.0

    def active(self) -> bool:
        return time.time() < self.until

    def grant(self, seconds: float) -> None:
        self.until = time.time() + seconds
        info(_c("33", f"Write auto-approval ON ({self.describe()}). Press [r] to revoke."))

    def revoke(self) -> None:
        was = self.active()
        self.until = 0.0
        if was:
            info(_c("32", "Auto-approval revoked: writes ask for confirmation again."))

    def describe(self) -> str:
        if not self.active():
            return "off"
        if self.until == float("inf"):
            return "whole session"
        mins = max(1, round((self.until - time.time()) / 60))
        return f"~{mins} min left"


# ---------------------------------------------------------------- profiles


def _odbc(v: str) -> str:
    return "{" + v.replace("}", "}}") + "}"


class Profile:
    """One connection (open or dropped). It stores neither user nor password."""

    def __init__(self, spec: vault.ConnSpec, overrides: dict, defaults: dict) -> None:
        get = lambda k, d=None: overrides.get(k, defaults.get(k, d))  # noqa: E731
        self.name = spec.name
        self.type = spec.type
        self.auth = spec.auth
        self.server = spec.server
        self.port = spec.port
        self.database = spec.database
        self.encrypt = spec.encrypt
        self.trust_cert = spec.trust_server_certificate
        self.options = spec.options
        self.driver: str = get("driver", "ODBC Driver 18 for SQL Server")
        self.write_policy: str = get("write_policy", "confirm")
        self.max_rows: int = int(get("max_rows", 1000))
        self.query_timeout: int = int(get("query_timeout", 60))
        self.conn: pyodbc.Connection | None = None
        if self.write_policy not in ("confirm", "trust", "deny"):
            raise ValueError(f"[{self.name}] write_policy must be confirm | trust | deny")

    def public(self) -> dict:
        """What Claude sees: no server, nothing from the vault."""
        return {
            "name": self.name,
            "type": self.type,
            "database": self.database,
            "write_policy": self.write_policy,
            "connected": self.conn is not None,
        }

    def describe(self) -> str:
        """For the broker window only."""
        srv = f"{self.server},{self.port}" if self.port else self.server
        return f"{srv}/{self.database or '(default)'}"

    def connection_string(self, user: str, pwd: str) -> str:
        srv = f"{self.server},{self.port}" if self.port else self.server
        parts = [f"DRIVER={_odbc(self.driver)}", f"SERVER={_odbc(srv)}"]
        if self.database:
            parts.append(f"DATABASE={_odbc(self.database)}")
        if self.auth == "windows":
            parts.append("Trusted_Connection=yes")
        else:
            parts += [f"UID={_odbc(user)}", f"PWD={_odbc(pwd)}"]
        parts += [
            f"Encrypt={'yes' if self.encrypt else 'no'}",
            f"TrustServerCertificate={'yes' if self.trust_cert else 'no'}",
            "APP=dbbroker",
        ]
        if self.options:
            parts += [f"{k}={_odbc(v)}" for k, v in vault._split_conn_string(self.options)]
        return ";".join(parts)

    def connect(self, user: str, pwd: str) -> None:
        conn = pyodbc.connect(self.connection_string(user, pwd), autocommit=False, timeout=15)
        conn.timeout = self.query_timeout
        self.conn = conn


# ---------------------------------------------------------------- results


def _jsonable(v: Any) -> Any:
    if isinstance(v, (dt.datetime, dt.date, dt.time)):
        return v.isoformat()
    if isinstance(v, decimal.Decimal):
        return str(v)
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return "0x" + b[:256].hex() + ("…" if len(b) > 256 else "")
    return v


def _collect(cur: pyodbc.Cursor, max_rows: int) -> list[dict]:
    sets: list[dict] = []
    while True:
        if cur.description:
            cols = [d[0] for d in cur.description]
            rows = cur.fetchmany(max_rows + 1)
            sets.append(
                {
                    "columns": cols,
                    "rows": [[_jsonable(v) for v in r] for r in rows[:max_rows]],
                    "truncated": len(rows) > max_rows,
                }
            )
        elif cur.rowcount != -1:
            sets.append({"rowcount": cur.rowcount})
        if not cur.nextset():
            break
    return sets


def _clean_error(e: Exception) -> str:
    msg = str(e.args[1]) if isinstance(e, pyodbc.Error) and len(e.args) > 1 else str(e)
    msg = re.sub(r"(\[[^\]]*\])+", "", msg)  # strip [Microsoft][ODBC Driver ...][SQL Server]
    msg = re.sub(r"\s*\(\d+\)\s*\(SQL\w+\)", "", msg)
    return msg.strip()


# ---------------------------------------------------------------- broker


class Broker:
    def __init__(self, cfg: dict) -> None:
        b = cfg.get("broker", {})
        self.port = int(b.get("port", 0))
        self.confirm_timeout = int(b.get("confirm_timeout", 120))
        # true = don't open the vault unless the code is protected
        self.require_protected = bool(b.get("require_protected", False))
        self.default_name: str | None = b.get("default_connection")
        self.defaults: dict = cfg.get("defaults", {})
        self.overrides: dict = cfg.get("connections", {})  # per-connection settings (write_policy, max_rows…)
        self.vault_cfg: dict = cfg.get("vault", {})
        self.profiles: dict[str, Profile] = {}
        self.default: str | None = None
        self.only: list[str] | None = None  # -Connection: only these
        self.location: vault.VaultLocation | None = None
        self.trust = Trust()
        self.running = True
        self.config_path: Path | None = None
        self.secure: bool | None = None  # result of check_installation()

    def add_profile(self, spec: vault.ConnSpec) -> Profile:
        p = Profile(spec, self.overrides.get(spec.name, {}), self.defaults)
        self.profiles[spec.name] = p
        if self.default_name in self.profiles:
            self.default = self.default_name
        elif self.default is None:
            self.default = spec.name
        return p

    # -- code verification ------------------------------------------------

    def integrity_targets(self) -> list[Path]:
        """Everything that handles the credentials: the whole broker/ folder (code, Python, libraries,
        config) and, if Python or the config came from somewhere else, those paths too."""
        candidates = [BROKER_ROOT, Path(sys.base_prefix), Path(sys.prefix)]
        if self.config_path:
            candidates.append(self.config_path)
        paths: list[Path] = []
        for c in (p.resolve() for p in candidates):
            if not any(c == p or p in c.parents for p in paths):
                paths.append(c)
        return paths

    def check_installation(self) -> list[str]:
        problems = integrity.verify(paths=self.integrity_targets())
        if not sys.flags.isolated:
            problems.insert(0, "Python is not running in isolated mode (-I): user environment variables could load code")
        if not _is_admin():
            problems.insert(0, "the broker is not running elevated: a non-elevated process could read its memory")
        return problems

    def report_installation(self, verbose: bool = False) -> None:
        problems = self.check_installation()
        self.secure = not problems
        if self.secure:
            info(_c("32;1", "PROTECTED CODE: nothing that handles the credentials can be modified without elevation."))
            return
        info(_c("33;1", "CODE IN NORMAL MODE: the broker never reveals the credentials, but it can be modified without elevation."))
        print(_c("33", r"  An agent with access to your user could tamper with it. To lock it down: broker\install-protected.ps1 (README)."))
        if verbose:
            for p in problems[:8]:
                print("   " + p)
            if len(problems) > 8:
                print(f"   … and {len(problems) - 8} more")
        sys.stdout.flush()

    # -- vault ---------------------------------------------------------------

    def resolve_vault(self, mode: str | None, name: str | None) -> vault.VaultLocation:
        if self.vault_cfg.get("path") and not mode and not name:  # custom vault (e.g. KeeShare)
            kf = self.vault_cfg.get("key_file")
            return vault.VaultLocation(Path(self.vault_cfg["path"]), Path(kf) if kf else None, "custom")
        mode = mode or self.vault_cfg.get("mode") or "auto"
        name = name or self.vault_cfg.get("name") or vault.DEFAULT_NAME
        if mode == "auto":
            secure = vault.VaultLocation.standard("secure", name)
            insecure = vault.VaultLocation.standard("insecure", name)
            if _is_admin():
                if secure.kdbx.exists():
                    return secure
                if insecure.kdbx.exists():
                    return insecure
                raise VaultMissing(secure)  # there is none: offer the secure one
            # Without elevation you can't see inside the secure folder (that's the point), only whether it exists.
            if insecure.kdbx.exists():
                return insecure
            if secure.kdbx.parent.exists() or vault.legacy_secure_dir().exists():
                raise SystemExit(r"There is a secure vault and the broker is not running elevated: use broker\start-broker.ps1 (without -NoElevate).")
            raise VaultMissing(insecure)
        loc = vault.VaultLocation.standard(mode, name)
        if not loc.kdbx.exists():
            raise VaultMissing(loc)
        return loc

    def check_vault(self) -> bool:
        loc = self.location
        assert loc is not None
        if loc.mode == "secure":
            problems = integrity.verify(secrets=[loc.kdbx.parent])
            if problems:
                info(_c("31;1", "SECURE VAULT BADLY PROTECTED: someone who is not an administrator can read or change it."))
                for p in problems[:5]:
                    print("   " + p)
                print(_c("33", "  Create it again with -NewVault -Secure, or check the folder permissions."), flush=True)
                return False
            info(_c("32", f"SECURE vault: {loc.kdbx} (only administrators can read it)."))
        elif loc.mode == "insecure":
            info(_c("33", f"INSECURE vault: {loc.kdbx}"))
            print(_c("33", "  Any process running as you can read it (including an AI agent)."), flush=True)
        else:
            info(f"Custom vault: {loc.kdbx}")
        return True

    # -- connection --------------------------------------------------------

    def connect_all(self, only_disconnected: bool = False) -> None:
        if self.require_protected and not self.secure:
            info(_c("31;1", "require_protected = true and the code is not protected: the vault will not be opened."))
            return
        if only_disconnected:
            names = [n for n, p in self.profiles.items() if not p.conn]
            if not names:
                info("All connections are connected.")
                return
        else:
            names = self.only
        password = None
        specs: dict[str, vault.ConnSpec] = {}
        try:
            if self.vault_cfg.get("password"):
                _flush_keys()
                password = getpass.getpass("Vault password (not shown): ")
            try:
                specs = vault.read(self.location, password, names)  # type: ignore[arg-type]
            except Exception as e:  # noqa: BLE001 - shown ONLY in this window
                msg = str(e)
                if isinstance(e, PermissionError) or "Errno 13" in msg or "Permission denied" in msg:
                    msg = "no permission to read the vault (is the broker not running elevated?)"
                info(_c("31", f"Vault: {msg}"))
                return
            finally:
                password = None
            if not specs:
                info(_c("33", "The vault has no connections. Add some with: start-broker.ps1 -NewVault -Secure|-Insecure"))
            for spec in specs.values():
                p = self.profiles.get(spec.name) or self.add_profile(spec)
                try:
                    p.connect(spec.user, spec.password)
                    info(_c("32", f"[{p.name}] connected to {p.describe()}"))
                except Exception as e:  # noqa: BLE001 - shown ONLY in this window
                    p.conn = None
                    info(_c("31", f"[{p.name}] could not connect: {_clean_error(e)}"))
        finally:
            for spec in specs.values():  # best effort: Python can't wipe strings from memory
                spec.user = spec.password = ""
            specs.clear()

    # -- requests ----------------------------------------------------------

    def handle(self, req: dict) -> dict:
        op = req.get("op")
        if op == "status":
            return {
                "ok": True,
                "default_connection": self.default,
                "connections": [p.public() for p in self.profiles.values()],
                "write_auto_approve": self.trust.describe(),
            }
        if op == "execute":
            return self.execute(req)
        return {"ok": False, "error": f"unknown operation: {op!r}"}

    def execute(self, req: dict) -> dict:
        name = req.get("connection") or self.default
        p = self.profiles.get(name)
        if not p:
            return {"ok": False, "error": f"connection '{name}' does not exist. Available: {list(self.profiles)}"}
        if not p.conn:
            return {"ok": False, "error": f"[{name}] is disconnected. The user must reconnect from the broker window (key c)."}
        sql = str(req.get("sql") or "")
        if not sql.strip():
            return {"ok": False, "error": "empty sql"}
        params = req.get("params") or []
        max_rows = max(1, min(int(req.get("max_rows") or p.max_rows), p.max_rows))
        reasons = sqlclass.write_reasons(sql)
        is_write = bool(reasons)
        first = " ".join(sql.split())[:110]
        tag = _c("35", "WRITE") if is_write else _c("36", "read")

        if is_write:
            if p.write_policy == "deny":
                info(f"[{name}] {tag} BLOCKED (write_policy=deny): {first}")
                return {"ok": False, "error": f"[{name}] is read-only (write_policy=deny)."}
            if p.write_policy == "trust":
                info(f"[{name}] {tag} auto-approved (write_policy=trust): {first}")
            elif self.trust.active():
                info(f"[{name}] {tag} auto-approved ({self.trust.describe()}): {first}")
            elif not self.confirm(p, sql, reasons):
                return {"ok": False, "error": "The user REJECTED this write in the broker window. Don't retry without asking them."}
        else:
            info(f"[{name}] {tag}: {first}")

        cur = p.conn.cursor()
        try:
            cur.execute(sql, *params) if params else cur.execute(sql)
            results = _collect(cur, max_rows)
            if is_write:
                p.conn.commit()
            else:
                p.conn.rollback()  # reads NEVER persist anything
            msgs = [m[1] for m in (cur.messages or [])]
        except pyodbc.Error as e:
            state = e.args[0] if e.args else ""
            try:
                p.conn.rollback()
            except pyodbc.Error:
                pass
            if state in LINK_ERRORS:
                p.conn = None
                info(_c("31", f"[{name}] connection lost. Press [c] to reconnect."))
            err = _clean_error(e)
            info(_c("31", f"[{name}] error: {err}"))
            return {"ok": False, "error": err}
        finally:
            cur.close()
        summary = ", ".join(
            f"{len(s['rows'])} rows" if "rows" in s else f"{s['rowcount']} affected" for s in results
        )
        info(f"[{name}]   → {'commit' if is_write else 'ok'} ({summary or 'no results'})")
        out: dict = {"ok": True, "connection": name, "kind": "write" if is_write else "read", "results": results}
        if msgs:
            out["messages"] = [re.sub(r"(\[[^\]]*\])+", "", m) for m in msgs]
        return out

    def confirm(self, p: Profile, sql: str, reasons: list[str]) -> bool:
        _flush_keys()
        bar = "═" * 72
        print("\a\n" + _c("33", bar))
        print(_c("33;1", f"  Claude wants to WRITE to [{p.name}]  {p.server}/{p.database or ''}"))
        print(_c("33", f"  Reason: {', '.join(reasons)}"))
        print(_c("33", bar))
        print(sql.strip())
        print(_c("33", bar))
        print(
            f"  [y] Yes   [n] No   [t] Yes + auto-approve {TRUST_MINUTES} min   [s] Yes + auto-approve whole session"
        )
        print(_c("90", f"  (auto-rejected in {self.confirm_timeout}s)"), flush=True)
        deadline = time.monotonic() + self.confirm_timeout
        while time.monotonic() < deadline:
            k = _read_key()
            if k == "y":
                info(_c("32", "Approved."))
                return True
            if k == "n":
                info(_c("31", "Rejected."))
                return False
            if k == "t":
                self.trust.grant(TRUST_MINUTES * 60)
                return True
            if k == "s":
                self.trust.grant(float("inf"))
                return True
            time.sleep(0.05)
        info(_c("31", "No answer: rejected."))
        return False

    # -- idle keyboard -----------------------------------------------------

    def help(self) -> None:
        print(
            _c("90", "  Keys: ")
            + "[t] auto-approve writes 30 min  [s] … whole session  [r] revoke  "
            "[c] reconnect dropped  [l] status  [q] quit  [?] help",
            flush=True,
        )

    def on_key(self, k: str) -> None:
        if k == "t":
            self.trust.grant(TRUST_MINUTES * 60)
        elif k == "s":
            self.trust.grant(float("inf"))
        elif k == "r":
            self.trust.revoke()
        elif k == "c":
            self.connect_all(only_disconnected=True)
        elif k == "l":
            for p in self.profiles.values():
                st = _c("32", "connected") if p.conn else _c("31", "disconnected")
                d = " (default)" if p.name == self.default else ""
                info(f"[{p.name}]{d} {p.describe()} · {st} · write_policy={p.write_policy}")
            info(f"Auto-approval: {self.trust.describe()}")
        elif k == "q":
            self.running = False
        elif k == "?":
            self.help()

    # -- server ------------------------------------------------------------

    def serve(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        srv.bind(("127.0.0.1", self.port))
        srv.listen(8)
        srv.settimeout(0.25)
        port = srv.getsockname()[1]
        key = secrets.token_bytes(32)
        sf = protocol.state_file()
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(json.dumps({"port": port, "key": key.hex(), "pid": os.getpid()}), encoding="utf-8")
        up = [n for n, pr in self.profiles.items() if pr.conn]
        if up:
            info(f"Listening on 127.0.0.1:{port}. You can open Claude now.")
        else:
            info(_c("31;1", f"Listening on 127.0.0.1:{port}, but NO connection is up: Claude will have nothing to query."))
            print(_c("31", "  Fix the cause above and press [c] to retry, or [q] to quit."), flush=True)
        self.help()
        try:
            while self.running:
                k = _read_key()
                if k:
                    self.on_key(k)
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                with c:
                    self._client(c, key)
        finally:
            srv.close()
            try:
                if json.loads(sf.read_text(encoding="utf-8")).get("pid") == os.getpid():
                    sf.unlink()
            except (OSError, ValueError):
                pass
            for p in self.profiles.values():
                if p.conn:
                    try:
                        p.conn.close()
                    except pyodbc.Error:
                        pass
            info("Broker stopped.")

    def _client(self, c: socket.socket, key: bytes) -> None:
        c.settimeout(30)
        try:
            if not protocol.server_handshake(c, key):
                info(_c("31", "Client rejected: invalid session key."))
                return
            req = protocol.recv_msg(c)
            try:
                resp = self.handle(req if isinstance(req, dict) else {})
            except Exception as e:  # noqa: BLE001
                info(_c("31", f"Internal error: {e}"))
                resp = {"ok": False, "error": "internal broker error (see its window)"}
            c.settimeout(30)
            protocol.send_msg(c, resp)
        except (OSError, ValueError, ConnectionError) as e:
            info(_c("31", f"Client disconnected: {e}"))


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def _migrate_legacy() -> None:
    """Vaults from before the rename (sqlmcp → dbbroker) move to the new names."""
    try:
        for msg in vault.migrate_legacy(_is_admin()):
            info(_c("33", msg))
    except Exception as e:  # noqa: BLE001
        info(_c("31", f"Could not migrate the vaults from the old sqlmcp names: {e}"))


def list_vaults_cmd() -> None:
    _migrate_legacy()
    rows = vault.list_vaults(_is_admin())
    print(_c("1", "dbbroker vaults") + _c("90", f"  · registry: {vault.REGISTRY}"))
    if not rows:
        print(r"  (none) Create one with: broker\start-broker.ps1 -NewVault")
        return
    colors = {"ok": "32", "missing": "31", "unregistered": "33"}
    for r in rows:
        kind = "SECURE  " if r.get("mode") == "secure" else "INSECURE"
        st = r.get("status", "")
        print(f"  {r.get('name', '?'):<16} {kind}  {_c(colors.get(st, '90'), st)}")
        if r.get("connections"):
            print(f"      connections: {', '.join(r['connections'])}")
        if r.get("updated"):
            print(_c("90", f"      updated: {r['updated']}"))
    if any(r.get("status", "").startswith("unverified") for r in rows):
        print(_c("33", "  Secure vaults can only be verified when elevated (their folder isn't readable without elevation)."))


def _relaunch_elevated_creating_secure(args: argparse.Namespace) -> None:
    """Opens start-broker.ps1 in an ELEVATED window that creates the secure vault and starts the broker there."""
    script = BROKER_ROOT / "start-broker.ps1"
    ps = integrity._system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    params = f'-NoProfile -ExecutionPolicy Bypass -NoExit -File "{script}" -Child -Secure -CreateMissing'
    if args.vault_name:
        params += f' -VaultName "{args.vault_name}"'
    if args.connection:
        params += f' -Connection "{args.connection}"'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(ps), params, str(BROKER_ROOT), 1)
    if rc <= 32:  # the user declined UAC, or another error
        sys.exit("Could not open the elevated window (was UAC cancelled?). The secure vault requires elevation.")
    info("An administrator window opened that creates the secure vault and starts the broker. You can close this one.")


class VaultMissing(Exception):
    def __init__(self, loc: vault.VaultLocation) -> None:
        super().__init__(str(loc.kdbx))
        self.loc = loc


def new_vault(args: argparse.Namespace, then_start: bool = False) -> None:
    """-NewVault: creates the vault (or adds connections to an existing one). Default: secure."""
    mode = args.vault_mode if args.vault_mode in ("secure", "insecure") else "secure"
    if mode == "secure" and not _is_admin():
        sys.exit(r"The secure vault requires elevation: use broker\start-broker.ps1 (without -NoElevate).")
    _migrate_legacy()
    loc = vault.VaultLocation.standard(mode, args.vault_name or vault.DEFAULT_NAME)
    print(_c("1", "dbbroker · new vault") + _c("90", f"  · {loc.kdbx}"))
    if mode == "secure":
        vault.protect_dir(loc.kdbx.parent)
        problems = integrity.verify(secrets=[loc.kdbx.parent])
        if problems:
            for p in problems[:5]:
                print("   " + p)
            sys.exit("Could not protect the vault folder.")
        info(_c("32", f"Protected folder: {loc.kdbx.parent} (only SYSTEM and Administrators can read it)."))
    else:
        info(_c("33", f"INSECURE vault in {loc.kdbx.parent}: any process running as you will be able to read it."))

    # If it already exists, open it BEFORE asking for data: if it's locked, fail before you paste anything.
    db = created = None
    if loc.kdbx.exists():
        try:
            db, created = vault.open_or_create(loc)
        except Exception as e:  # noqa: BLE001
            sys.exit(f"Could not open the vault: {e}")

    src = Path(args.import_file).resolve() if args.import_file else None
    try:
        if src:
            specs = vault.parse_import(src.read_text(encoding="utf-8"))
        elif args.console:
            print("Enter the connection details. The password or connection string is not shown.")
            specs = vault.ask_connections()
        else:
            info("The editor window is open: paste or type the connections and press Save.")
            from . import editor

            specs = editor.edit_connections()
            info("Clipboard cleared.")
            if editor.clipboard_history_enabled():
                print(_c("33", "  Clipboard history (Win+V) is on: if you pasted a connection string,\n"
                               "  it's still there. Clear it with Win+V → 'Clear all'."))
            if specs is None:
                sys.exit("Cancelled: nothing was saved.")
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        sys.exit(f"Invalid data: {e}")

    if db is None:
        db, created = vault.open_or_create(loc)
    saved = []
    for spec in specs:
        if vault.find(db, spec.name) is not None:
            a = input(f"  Connection '{spec.name}' already exists. Replace it? [y/N]: ").strip().lower()
            if a not in ("y", "yes"):
                continue
        vault.store(db, spec)
        saved.append(spec.name)
        spec.user = spec.password = ""
    db.save()
    all_names = [e.title for e in db.root_group.entries]
    del db
    info(_c("32", f"{'Vault created' if created else 'Vault updated'}: {', '.join(saved) or '(no changes)'}"))
    try:
        vault.register(loc, args.vault_name or vault.DEFAULT_NAME, all_names)
    except OSError as e:
        info(_c("33", f"Could not update the vault registry ({vault.REGISTRY}): {e}"))
    if src:
        vault.shred(src)
        info(_c("32", f"{src} overwritten with zeros and deleted."))
        print(_c("33", "  If you edited it with an editor that keeps backups (Windows 11 Notepad, VS Code…),\n"
                       "  a copy may remain in its cache inside your profile."))
    if not then_start:
        flag = "" if mode == "secure" else " -Insecure"
        print(f"\nStart the broker with: broker\\start-broker.ps1{flag}"
              + (f" -VaultName {args.vault_name}" if args.vault_name else ""))


def main() -> None:
    ap = argparse.ArgumentParser(description="dbbroker: database connection broker for dbbroker-mcp.")
    ap.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    ap.add_argument("--check", action="store_true", help="only check the installation and exit (0 = protected)")
    ap.add_argument("--vault-mode", choices=["auto", "secure", "insecure"], help="which vault to use (default: auto)")
    ap.add_argument("--vault-name", help=f"vault name (default: {vault.DEFAULT_NAME})")
    ap.add_argument("--connection", help="only these connections, comma-separated (default: all)")
    ap.add_argument("--new-vault", action="store_true", help="create the vault or add connections to it")
    ap.add_argument("--from", dest="import_file", help="with --new-vault: import from a .toml and delete it")
    ap.add_argument("--console", action="store_true", help="with --new-vault: ask in the console instead of the window")
    ap.add_argument("--create-if-missing", choices=["secure", "insecure"], help=argparse.SUPPRESS)
    ap.add_argument("--list-vaults", action="store_true", help="list the vaults (registry + disk) and exit")
    args = ap.parse_args()
    _enable_ansi()

    if args.list_vaults:
        list_vaults_cmd()
        return

    if args.new_vault:
        new_vault(args)
        return

    config = args.config.resolve()
    cfg: dict = {}
    if config.exists():
        with config.open("rb") as f:
            cfg = tomllib.load(f)
    broker = Broker(cfg)
    broker.config_path = config if config.exists() else None
    print(_c("1", "dbbroker") + _c("90", f"  · config: {config if config.exists() else '(no config, using defaults)'}"))
    if args.check:
        broker.report_installation(verbose=True)
        sys.exit(0 if broker.secure else 1)
    if _is_admin():
        info(_c("32", "Running ELEVATED: a non-elevated process (Claude) can't read this one's memory."))
    else:
        info(_c("33", "Running NOT elevated: another process of yours could read this one's memory."))
    broker.report_installation()
    _migrate_legacy()
    try:
        broker.location = broker.resolve_vault(args.vault_mode, args.vault_name)
    except VaultMissing:
        if args.create_if_missing:
            mode = args.create_if_missing
        else:
            info(_c("33;1", "There is no vault yet."))
            _flush_keys()
            while True:
                a = input("Create a vault now? [S: secure, I: insecure, N: no]: ").strip().lower()
                if a in ("s", "i", "n"):
                    break
            if a == "n":
                sys.exit(r"No vault, no connections. Create it with: broker\start-broker.ps1 -NewVault")
            mode = "secure" if a == "s" else "insecure"
        if mode == "secure" and not _is_admin():
            _relaunch_elevated_creating_secure(args)
            return
        args.vault_mode = mode
        new_vault(args, then_start=True)
        broker.location = broker.resolve_vault(mode, args.vault_name)
    if args.connection:
        broker.only = [c.strip() for c in args.connection.split(",") if c.strip()]
    if broker.check_vault():
        broker.connect_all()
    try:
        broker.serve()
    except KeyboardInterrupt:
        info("Ctrl+C")


def _enable_ansi() -> None:
    """ANSI colors via the API (not os.system(""), which would run %COMSPEC%, a variable editable without elevation)."""
    try:
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k32.GetConsoleMode(h, ctypes.byref(mode)):
            k32.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except OSError:
        pass


if __name__ == "__main__":
    main()
