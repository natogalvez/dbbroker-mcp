"""sqlmcp-broker: mantiene las conexiones a SQL Server. Las credenciales nunca salen de aquí.

Lo arrancas TÚ, en tu propia ventana (idealmente como administrador), ANTES de abrir
Claude. Pide la master password de KeePassXC, obtiene usuario/clave, conecta y descarta
las credenciales. Después solo responde "ejecuta esta query" por 127.0.0.1.

Ningún comando del protocolo devuelve credenciales, cadenas de conexión ni configuración
de KeePass. Las escrituras requieren tu aprobación en esta ventana.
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

from . import integrity, keepass, protocol, sqlclass

# Carpeta broker/: código, Python (.python), dependencias (.venv), caché de uv y config, todo adentro.
BROKER_ROOT = Path(__file__).resolve().parent.parent
# broker/config/broker.toml (en .gitignore; el repo solo trae broker.example.toml).
DEFAULT_CONFIG = BROKER_ROOT / "config" / "broker.toml"
LINK_ERRORS = ("08S01", "08001", "08003", "08004", "08007", "HYT01")
TRUST_MINUTES = 30

# ---------------------------------------------------------------- consola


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
    if ch in ("\x00", "\xe0"):  # tecla especial: descartar el segundo código
        msvcrt.getwch()
        return None
    return ch.lower()


# ---------------------------------------------------------------- confianza


class Trust:
    """Auto-aprobación de escrituras. Solo se activa desde ESTA ventana, nunca por el protocolo."""

    def __init__(self) -> None:
        self.until = 0.0

    def active(self) -> bool:
        return time.time() < self.until

    def grant(self, seconds: float) -> None:
        self.until = time.time() + seconds
        info(_c("33", f"Auto-aprobación de escrituras ACTIVADA ({self.describe()}). Tecla [r] para revocar."))

    def revoke(self) -> None:
        was = self.active()
        self.until = 0.0
        if was:
            info(_c("32", "Auto-aprobación revocada: las escrituras vuelven a pedir confirmación."))

    def describe(self) -> str:
        if not self.active():
            return "desactivada"
        if self.until == float("inf"):
            return "toda la sesión"
        mins = max(1, round((self.until - time.time()) / 60))
        return f"~{mins} min restantes"


# ---------------------------------------------------------------- perfiles


def _odbc(v: str) -> str:
    return "{" + v.replace("}", "}}") + "}"


class Profile:
    def __init__(self, name: str, cfg: dict, defaults: dict) -> None:
        get = lambda k, d=None: cfg.get(k, defaults.get(k, d))  # noqa: E731
        self.name = name
        self.server: str = cfg["server"]
        self.database: str | None = cfg.get("database")
        self.auth: str = get("auth", "keepass")
        self.entry: str | None = cfg.get("keepass_entry")
        self.driver: str = get("driver", "ODBC Driver 18 for SQL Server")
        self.encrypt: bool = get("encrypt", True)
        self.trust_cert: bool = get("trust_server_certificate", False)
        self.write_policy: str = get("write_policy", "confirm")
        self.max_rows: int = int(get("max_rows", 1000))
        self.query_timeout: int = int(get("query_timeout", 60))
        self.conn: pyodbc.Connection | None = None
        if self.auth not in ("keepass", "windows"):
            raise ValueError(f"[{name}] auth debe ser 'keepass' o 'windows'")
        if self.auth == "keepass" and not self.entry:
            raise ValueError(f"[{name}] falta keepass_entry")
        if self.write_policy not in ("confirm", "trust", "deny"):
            raise ValueError(f"[{name}] write_policy debe ser confirm | trust | deny")

    def public(self) -> dict:
        return {
            "name": self.name,
            "server": self.server,
            "database": self.database,
            "write_policy": self.write_policy,
            "connected": self.conn is not None,
        }

    def connect(self, user: str | None = None, pwd: str | None = None) -> None:
        parts = [f"DRIVER={_odbc(self.driver)}", f"SERVER={_odbc(self.server)}"]
        if self.database:
            parts.append(f"DATABASE={_odbc(self.database)}")
        if self.auth == "windows":
            parts.append("Trusted_Connection=yes")
        else:
            parts += [f"UID={_odbc(user or '')}", f"PWD={_odbc(pwd or '')}"]
        parts += [
            f"Encrypt={'yes' if self.encrypt else 'no'}",
            f"TrustServerCertificate={'yes' if self.trust_cert else 'no'}",
            "APP=sqlmcp-broker",
        ]
        try:
            conn = pyodbc.connect(";".join(parts), autocommit=False, timeout=15)
        finally:
            parts.clear()
        conn.timeout = self.query_timeout
        self.conn = conn


# ---------------------------------------------------------------- resultados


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
    msg = re.sub(r"(\[[^\]]*\])+", "", msg)  # quitar [Microsoft][ODBC Driver ...][SQL Server]
    msg = re.sub(r"\s*\(\d+\)\s*\(SQL\w+\)", "", msg)
    return msg.strip()


# ---------------------------------------------------------------- broker


class Broker:
    def __init__(self, cfg: dict) -> None:
        self.kp = cfg.get("keepass", {})
        b = cfg.get("broker", {})
        self.port = int(b.get("port", 0))
        self.confirm_timeout = int(b.get("confirm_timeout", 120))
        defaults = cfg.get("defaults", {})
        conns = cfg.get("connections", {})
        if not conns:
            raise ValueError("La config no define ninguna [connections.<nombre>]")
        self.profiles = {n: Profile(n, c, defaults) for n, c in conns.items()}
        self.default = b.get("default_connection") or next(iter(self.profiles))
        if self.default not in self.profiles:
            raise ValueError(f"default_connection '{self.default}' no existe")
        self.trust = Trust()
        self.running = True
        # true = no pedir la master password salvo en modo protegido
        self.require_protected = bool(b.get("require_protected", False))
        self.config_path: Path | None = None
        self.secure: bool | None = None  # resultado de check_installation()

    # -- verificación ------------------------------------------------------

    def integrity_targets(self) -> tuple[list[Path], Path | None]:
        """Todo lo que toca la master password: la carpeta broker/ entera (código, Python, librerías,
        config) y, si Python o la config vinieran de otro lado, esas rutas también."""
        candidates = [BROKER_ROOT, Path(sys.base_prefix), Path(sys.prefix)]
        if self.config_path:
            candidates.append(self.config_path)
        if self.kp.get("key_file"):
            candidates.append(Path(self.kp["key_file"]))
        paths: list[Path] = []
        for c in (p.resolve() for p in candidates):
            if not any(c == p or p in c.parents for p in paths):
                paths.append(c)
        signed = Path(self.kp["cli"]) if self.kp.get("backend", "pykeepass") == "cli" else None
        return paths, signed

    def check_installation(self) -> list[str]:
        paths, signed = self.integrity_targets()
        problems = integrity.verify(paths=paths, signed=signed)
        if not sys.flags.isolated:
            problems.insert(0, "Python no corre en modo aislado (-I): variables de entorno del usuario podrían cargar código")
        if not _is_admin():
            problems.insert(0, "el broker no corre elevado: un proceso sin elevar podría leer su memoria")
        return problems

    def report_installation(self, verbose: bool = False) -> None:
        problems = self.check_installation()
        self.secure = not problems
        if self.secure:
            info(_c("32;1", "MODO PROTEGIDO: nada de lo que toca la master password es modificable sin elevar."))
            return
        info(_c("33;1", "MODO NORMAL: el broker nunca revela las credenciales, pero su código es modificable sin elevar."))
        print(_c("33", "  Un agente con acceso a tu usuario podría alterarlo. Para blindarlo: broker\\install-protected.ps1 (README)."))
        if verbose:
            for p in problems[:8]:
                print("   " + p)
            if len(problems) > 8:
                print(f"   … y {len(problems) - 8} más")
        sys.stdout.flush()

    def may_ask_master(self) -> bool:
        if self.secure or not self.require_protected:
            return True
        info(_c("31;1", "require_protected = true y no estás en modo protegido: no se pedirá la master password."))
        return False

    # -- conexión ----------------------------------------------------------

    def connect_all(self, only_disconnected: bool = False) -> None:
        targets = [p for p in self.profiles.values() if not (only_disconnected and p.conn)]
        if not targets:
            info("Todos los perfiles están conectados.")
            return
        master: str | None = None
        creds: dict[str, tuple[str, str]] = {}
        try:
            kp_targets = [p for p in targets if p.auth == "keepass"]
            if kp_targets:
                if not self.kp.get("database"):
                    raise ValueError("Falta [keepass] database en la config")
                if self.kp.get("backend", "pykeepass") == "cli" and not self.kp.get("cli"):
                    raise ValueError("backend = 'cli' requiere [keepass] cli")
                if self.may_ask_master():
                    _flush_keys()
                    master = getpass.getpass("Master password de KeePassXC (no se muestra): ")
                    try:
                        creds = keepass.read(self.kp, master, sorted({p.entry or "" for p in kp_targets}))
                    except Exception as e:  # noqa: BLE001 - se muestra SOLO en esta ventana
                        info(_c("31", f"KeePass: {e}"))
                        targets = [p for p in targets if p.auth != "keepass"]
                    finally:
                        master = None
                else:
                    targets = [p for p in targets if p.auth != "keepass"]
            for p in targets:
                try:
                    if p.auth == "keepass":
                        p.connect(*creds[p.entry or ""])
                    else:
                        p.connect()
                    info(_c("32", f"[{p.name}] conectado a {p.server}/{p.database or '(default)'}"))
                except Exception as e:  # noqa: BLE001 - se muestra SOLO en esta ventana
                    p.conn = None
                    info(_c("31", f"[{p.name}] no se pudo conectar: {_clean_error(e)}"))
        finally:
            master = None
            creds.clear()  # best effort: Python no permite borrar strings de memoria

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
        return {"ok": False, "error": f"operación desconocida: {op!r}"}

    def execute(self, req: dict) -> dict:
        name = req.get("connection") or self.default
        p = self.profiles.get(name)
        if not p:
            return {"ok": False, "error": f"conexión '{name}' no existe. Disponibles: {list(self.profiles)}"}
        if not p.conn:
            return {"ok": False, "error": f"[{name}] está desconectada. El usuario debe reconectar desde la ventana del broker (tecla k)."}
        sql = str(req.get("sql") or "")
        if not sql.strip():
            return {"ok": False, "error": "sql vacío"}
        params = req.get("params") or []
        max_rows = max(1, min(int(req.get("max_rows") or p.max_rows), p.max_rows))
        reasons = sqlclass.write_reasons(sql)
        is_write = bool(reasons)
        first = " ".join(sql.split())[:110]
        tag = _c("35", "ESCRITURA") if is_write else _c("36", "lectura")

        if is_write:
            if p.write_policy == "deny":
                info(f"[{name}] {tag} BLOQUEADA (write_policy=deny): {first}")
                return {"ok": False, "error": f"[{name}] es de solo lectura (write_policy=deny)."}
            if p.write_policy == "trust":
                info(f"[{name}] {tag} auto-aprobada (write_policy=trust): {first}")
            elif self.trust.active():
                info(f"[{name}] {tag} auto-aprobada ({self.trust.describe()}): {first}")
            elif not self.confirm(p, sql, reasons):
                return {"ok": False, "error": "El usuario RECHAZÓ esta escritura en la ventana del broker. No reintentes sin preguntarle."}
        else:
            info(f"[{name}] {tag}: {first}")

        cur = p.conn.cursor()
        try:
            cur.execute(sql, *params) if params else cur.execute(sql)
            results = _collect(cur, max_rows)
            if is_write:
                p.conn.commit()
            else:
                p.conn.rollback()  # las lecturas NUNCA persisten nada
            msgs = [m[1] for m in (cur.messages or [])]
        except pyodbc.Error as e:
            state = e.args[0] if e.args else ""
            try:
                p.conn.rollback()
            except pyodbc.Error:
                pass
            if state in LINK_ERRORS:
                p.conn = None
                info(_c("31", f"[{name}] conexión perdida. Tecla [k] para reconectar."))
            err = _clean_error(e)
            info(_c("31", f"[{name}] error: {err}"))
            return {"ok": False, "error": err}
        finally:
            cur.close()
        summary = ", ".join(
            f"{len(s['rows'])} filas" if "rows" in s else f"{s['rowcount']} afectadas" for s in results
        )
        info(f"[{name}]   → {'commit' if is_write else 'ok'} ({summary or 'sin resultados'})")
        out: dict = {"ok": True, "connection": name, "kind": "write" if is_write else "read", "results": results}
        if msgs:
            out["messages"] = [re.sub(r"(\[[^\]]*\])+", "", m) for m in msgs]
        return out

    def confirm(self, p: Profile, sql: str, reasons: list[str]) -> bool:
        _flush_keys()
        bar = "═" * 72
        print("\a\n" + _c("33", bar))
        print(_c("33;1", f"  Claude quiere ESCRIBIR en [{p.name}]  {p.server}/{p.database or ''}"))
        print(_c("33", f"  Motivo: {', '.join(reasons)}"))
        print(_c("33", bar))
        print(sql.strip())
        print(_c("33", bar))
        print(
            f"  [s] Sí   [n] No   [t] Sí + auto-aprobar {TRUST_MINUTES} min   [c] Sí + auto-aprobar toda la sesión"
        )
        print(_c("90", f"  (se rechaza sola en {self.confirm_timeout}s)"), flush=True)
        deadline = time.monotonic() + self.confirm_timeout
        while time.monotonic() < deadline:
            k = _read_key()
            if k == "s":
                info(_c("32", "Aprobada."))
                return True
            if k == "n":
                info(_c("31", "Rechazada."))
                return False
            if k == "t":
                self.trust.grant(TRUST_MINUTES * 60)
                return True
            if k == "c":
                self.trust.grant(float("inf"))
                return True
            time.sleep(0.05)
        info(_c("31", "Sin respuesta: rechazada."))
        return False

    # -- teclado en reposo -------------------------------------------------

    def help(self) -> None:
        print(
            _c("90", "  Teclas: ")
            + "[t] auto-aprobar escrituras 30 min  [c] … toda la sesión  [r] revocar  "
            "[k] reconectar caídas  [l] estado  [q] salir  [?] ayuda",
            flush=True,
        )

    def on_key(self, k: str) -> None:
        if k == "t":
            self.trust.grant(TRUST_MINUTES * 60)
        elif k == "c":
            self.trust.grant(float("inf"))
        elif k == "r":
            self.trust.revoke()
        elif k == "k":
            self.connect_all(only_disconnected=True)
        elif k == "l":
            for p in self.profiles.values():
                st = _c("32", "conectado") if p.conn else _c("31", "desconectado")
                d = " (default)" if p.name == self.default else ""
                info(f"[{p.name}]{d} {p.server}/{p.database or ''} · {st} · write_policy={p.write_policy}")
            info(f"Auto-aprobación: {self.trust.describe()}")
        elif k == "q":
            self.running = False
        elif k == "?":
            self.help()

    # -- servidor ----------------------------------------------------------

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
        info(f"Escuchando en 127.0.0.1:{port}. Ya puedes abrir Claude.")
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
            info("Broker detenido.")

    def _client(self, c: socket.socket, key: bytes) -> None:
        c.settimeout(30)
        try:
            if not protocol.server_handshake(c, key):
                info(_c("31", "Cliente rechazado: clave de sesión inválida."))
                return
            req = protocol.recv_msg(c)
            try:
                resp = self.handle(req if isinstance(req, dict) else {})
            except Exception as e:  # noqa: BLE001
                info(_c("31", f"Error interno: {e}"))
                resp = {"ok": False, "error": "error interno del broker (ver su ventana)"}
            c.settimeout(30)
            protocol.send_msg(c, resp)
        except (OSError, ValueError, ConnectionError) as e:
            info(_c("31", f"Cliente desconectado: {e}"))


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def main() -> None:
    ap = argparse.ArgumentParser(description="Broker de conexiones SQL Server para sqlmcp.")
    ap.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    ap.add_argument("--check", action="store_true", help="solo verifica la instalación y sale (0 = protegida)")
    args = ap.parse_args()
    _enable_ansi()
    config = args.config.resolve()
    if not config.exists():
        sys.exit(f"No existe la config: {config}\nCopia config\\broker.example.toml como config\\broker.toml y ajústala.")
    with config.open("rb") as f:
        cfg = tomllib.load(f)
    broker = Broker(cfg)
    broker.config_path = config
    print(_c("1", "sqlmcp-broker") + _c("90", f"  · config: {config}"))
    if args.check:
        broker.report_installation(verbose=True)
        sys.exit(0 if broker.secure else 1)
    if _is_admin():
        info(_c("32", "Corriendo ELEVADO: un proceso sin elevar (Claude) no puede leer la memoria de este."))
    else:
        info(_c("33", "Corriendo SIN elevar: otro proceso tuyo podría leer la memoria de este."))
    broker.report_installation()
    broker.connect_all()
    try:
        broker.serve()
    except KeyboardInterrupt:
        info("Ctrl+C")


def _enable_ansi() -> None:
    """Colores ANSI vía API (no os.system(""), que ejecutaría %COMSPEC%, una variable editable sin elevar)."""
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
