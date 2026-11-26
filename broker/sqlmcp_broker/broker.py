"""sqlmcp-broker: mantiene las conexiones a SQL Server. Las credenciales nunca salen de aquí.

Lo arrancas TÚ (start-broker.ps1), en su propia ventana elevada, ANTES de abrir Claude.
Abre la bóveda (.kdbx + key file), conecta cada conexión y descarta las credenciales.
Después solo responde "ejecuta esta query" por 127.0.0.1.

Ningún comando del protocolo devuelve credenciales, servidores ni datos de la bóveda.
Las escrituras requieren tu aprobación en esta ventana.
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
    """Una conexión (abierta o caída). No guarda usuario ni clave."""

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
            raise ValueError(f"[{self.name}] write_policy debe ser confirm | trust | deny")

    def public(self) -> dict:
        """Lo que ve Claude: sin servidor ni nada de la bóveda."""
        return {
            "name": self.name,
            "type": self.type,
            "database": self.database,
            "write_policy": self.write_policy,
            "connected": self.conn is not None,
        }

    def describe(self) -> str:
        """Solo para la ventana del broker."""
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
            "APP=sqlmcp-broker",
        ]
        if self.options:
            parts += [f"{k}={_odbc(v)}" for k, v in vault._split_conn_string(self.options)]
        return ";".join(parts)

    def connect(self, user: str, pwd: str) -> None:
        conn = pyodbc.connect(self.connection_string(user, pwd), autocommit=False, timeout=15)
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
        b = cfg.get("broker", {})
        self.port = int(b.get("port", 0))
        self.confirm_timeout = int(b.get("confirm_timeout", 120))
        # true = no abrir la bóveda salvo con el código protegido
        self.require_protected = bool(b.get("require_protected", False))
        self.default_name: str | None = b.get("default_connection")
        self.defaults: dict = cfg.get("defaults", {})
        self.overrides: dict = cfg.get("connections", {})  # ajustes por conexión (write_policy, max_rows…)
        self.vault_cfg: dict = cfg.get("vault", {})
        self.profiles: dict[str, Profile] = {}
        self.default: str | None = None
        self.only: list[str] | None = None  # -Connection: solo estas
        self.location: vault.VaultLocation | None = None
        self.trust = Trust()
        self.running = True
        self.config_path: Path | None = None
        self.secure: bool | None = None  # resultado de check_installation()

    def add_profile(self, spec: vault.ConnSpec) -> Profile:
        p = Profile(spec, self.overrides.get(spec.name, {}), self.defaults)
        self.profiles[spec.name] = p
        if self.default_name in self.profiles:
            self.default = self.default_name
        elif self.default is None:
            self.default = spec.name
        return p

    # -- verificación del código -------------------------------------------

    def integrity_targets(self) -> list[Path]:
        """Todo lo que toca las credenciales: la carpeta broker/ entera (código, Python, librerías,
        config) y, si Python o la config vinieran de otro lado, esas rutas también."""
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
            problems.insert(0, "Python no corre en modo aislado (-I): variables de entorno del usuario podrían cargar código")
        if not _is_admin():
            problems.insert(0, "el broker no corre elevado: un proceso sin elevar podría leer su memoria")
        return problems

    def report_installation(self, verbose: bool = False) -> None:
        problems = self.check_installation()
        self.secure = not problems
        if self.secure:
            info(_c("32;1", "CÓDIGO PROTEGIDO: nada de lo que toca las credenciales es modificable sin elevar."))
            return
        info(_c("33;1", "CÓDIGO EN MODO NORMAL: el broker nunca revela las credenciales, pero es modificable sin elevar."))
        print(_c("33", r"  Un agente con acceso a tu usuario podría alterarlo. Para blindarlo: broker\install-protected.ps1 (README)."))
        if verbose:
            for p in problems[:8]:
                print("   " + p)
            if len(problems) > 8:
                print(f"   … y {len(problems) - 8} más")
        sys.stdout.flush()

    # -- bóveda --------------------------------------------------------------

    def resolve_vault(self, mode: str | None, name: str | None) -> vault.VaultLocation:
        if self.vault_cfg.get("path") and not mode and not name:  # bóveda propia (p. ej. KeeShare)
            kf = self.vault_cfg.get("key_file")
            return vault.VaultLocation(Path(self.vault_cfg["path"]), Path(kf) if kf else None, "custom")
        mode = mode or self.vault_cfg.get("mode") or "auto"
        name = name or self.vault_cfg.get("name") or "sqlmcp"
        if mode == "auto":
            secure = vault.VaultLocation.standard("secure", name)
            insecure = vault.VaultLocation.standard("insecure", name)
            if _is_admin():
                if secure.kdbx.exists():
                    return secure
                if insecure.kdbx.exists():
                    return insecure
                raise VaultMissing(secure)  # no hay ninguna: se ofrece la segura
            # Sin elevar no se puede ver dentro de la carpeta segura (es la idea), solo si existe.
            if insecure.kdbx.exists():
                return insecure
            if secure.kdbx.parent.exists():
                raise SystemExit(r"Hay una bóveda segura y el broker no corre elevado: usa broker\start-broker.ps1 (sin -NoElevate).")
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
                info(_c("31;1", "BÓVEDA SEGURA MAL PROTEGIDA: alguien que no es administrador puede leerla o cambiarla."))
                for p in problems[:5]:
                    print("   " + p)
                print(_c("33", "  Vuelve a crearla con -NewVault -Secure, o revisa los permisos de la carpeta."), flush=True)
                return False
            info(_c("32", f"Bóveda SEGURA: {loc.kdbx} (solo administradores pueden leerla)."))
        elif loc.mode == "insecure":
            info(_c("33", f"Bóveda INSEGURA: {loc.kdbx}"))
            print(_c("33", "  Cualquier proceso de tu usuario puede leerla (incluido un agente de IA)."), flush=True)
        else:
            info(f"Bóveda propia: {loc.kdbx}")
        return True

    # -- conexión ----------------------------------------------------------

    def connect_all(self, only_disconnected: bool = False) -> None:
        if self.require_protected and not self.secure:
            info(_c("31;1", "require_protected = true y el código no está protegido: no se abrirá la bóveda."))
            return
        if only_disconnected:
            names = [n for n, p in self.profiles.items() if not p.conn]
            if not names:
                info("Todas las conexiones están conectadas.")
                return
        else:
            names = self.only
        password = None
        specs: dict[str, vault.ConnSpec] = {}
        try:
            if self.vault_cfg.get("password"):
                _flush_keys()
                password = getpass.getpass("Contraseña de la bóveda (no se muestra): ")
            try:
                specs = vault.read(self.location, password, names)  # type: ignore[arg-type]
            except Exception as e:  # noqa: BLE001 - se muestra SOLO en esta ventana
                msg = str(e)
                if isinstance(e, PermissionError) or "Errno 13" in msg or "Permission denied" in msg:
                    msg = "sin permiso para leer la bóveda (¿el broker no corre elevado?)"
                info(_c("31", f"Bóveda: {msg}"))
                return
            finally:
                password = None
            if not specs:
                info(_c("33", "La bóveda no tiene conexiones. Agrega con: start-broker.ps1 -NewVault -Secure|-Insecure"))
            for spec in specs.values():
                p = self.profiles.get(spec.name) or self.add_profile(spec)
                try:
                    p.connect(spec.user, spec.password)
                    info(_c("32", f"[{p.name}] conectado a {p.describe()}"))
                except Exception as e:  # noqa: BLE001 - se muestra SOLO en esta ventana
                    p.conn = None
                    info(_c("31", f"[{p.name}] no se pudo conectar: {_clean_error(e)}"))
        finally:
            for spec in specs.values():  # best effort: Python no permite borrar strings de memoria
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
                info(f"[{p.name}]{d} {p.describe()} · {st} · write_policy={p.write_policy}")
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


def list_vaults_cmd() -> None:
    rows = vault.list_vaults(_is_admin())
    print(_c("1", "Bóvedas de sqlmcp") + _c("90", f"  · registro: {vault.REGISTRY}"))
    if not rows:
        print(r"  (ninguna) Crea una con: broker\start-broker.ps1 -NewVault")
        return
    colors = {"ok": "32", "falta": "31", "no registrada": "33"}
    for r in rows:
        kind = "SEGURA  " if r.get("mode") == "secure" else "INSEGURA"
        st = r.get("status", "")
        print(f"  {r.get('name', '?'):<16} {kind}  {_c(colors.get(st, '90'), st)}")
        if r.get("connections"):
            print(f"      conexiones: {', '.join(r['connections'])}")
        if r.get("updated"):
            print(_c("90", f"      actualizada: {r['updated']}"))
    if any(r.get("status", "").startswith("sin verificar") for r in rows):
        print(_c("33", "  Las bóvedas seguras solo se pueden verificar elevado (su carpeta no es legible sin elevar)."))


def _relaunch_elevated_creating_secure(args: argparse.Namespace) -> None:
    """Abre start-broker.ps1 en una ventana ELEVADA que crea la bóveda segura y arranca el broker ahí."""
    script = BROKER_ROOT / "start-broker.ps1"
    ps = integrity._system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    params = f'-NoProfile -ExecutionPolicy Bypass -NoExit -File "{script}" -Child -Secure -CreateMissing'
    if args.vault:
        params += f' -Vault "{args.vault}"'
    if args.connection:
        params += f' -Connection "{args.connection}"'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(ps), params, str(BROKER_ROOT), 1)
    if rc <= 32:  # el usuario rechazó el UAC u otro error
        sys.exit("No se pudo abrir la ventana elevada (¿se canceló el UAC?). La bóveda segura necesita elevar.")
    info("Se abrió una ventana de administrador que crea la bóveda segura y arranca el broker. Puedes cerrar esta.")


class VaultMissing(Exception):
    def __init__(self, loc: vault.VaultLocation) -> None:
        super().__init__(str(loc.kdbx))
        self.loc = loc


def new_vault(args: argparse.Namespace, then_start: bool = False) -> None:
    """-NewVault: crea la bóveda (o agrega conexiones a una existente). Default: segura."""
    mode = args.vault_mode if args.vault_mode in ("secure", "insecure") else "secure"
    if mode == "secure" and not _is_admin():
        sys.exit(r"La bóveda segura necesita correr elevado: usa broker\start-broker.ps1 (sin -NoElevate).")
    loc = vault.VaultLocation.standard(mode, args.vault or "sqlmcp")
    print(_c("1", "sqlmcp · nueva bóveda") + _c("90", f"  · {loc.kdbx}"))
    if mode == "secure":
        vault.protect_dir(loc.kdbx.parent)
        problems = integrity.verify(secrets=[loc.kdbx.parent])
        if problems:
            for p in problems[:5]:
                print("   " + p)
            sys.exit("No se pudo proteger la carpeta de la bóveda.")
        info(_c("32", f"Carpeta protegida: {loc.kdbx.parent} (solo SYSTEM y Administradores pueden leerla)."))
    else:
        info(_c("33", f"Bóveda INSEGURA en {loc.kdbx.parent}: cualquier proceso de tu usuario podrá leerla."))

    # Si ya existe, abrirla ANTES de pedir datos: si está bloqueada, que falle sin hacerte pegar nada.
    db = created = None
    if loc.kdbx.exists():
        try:
            db, created = vault.open_or_create(loc)
        except Exception as e:  # noqa: BLE001
            sys.exit(f"No se pudo abrir la bóveda: {e}")

    src = Path(args.import_file).resolve() if args.import_file else None
    try:
        if src:
            specs = vault.parse_import(src.read_text(encoding="utf-8"))
        elif args.console:
            print("Escribe los datos de la conexión. La clave o el connection string no se muestran.")
            specs = vault.ask_connections()
        else:
            info("Se abrió la ventana de edición: pega o escribe las conexiones y presiona Guardar.")
            from . import editor

            specs = editor.edit_connections()
            info("Portapapeles vaciado.")
            if editor.clipboard_history_enabled():
                print(_c("33", "  Tienes activado el historial del portapapeles (Win+V): si pegaste un connection\n"
                               "  string, sigue ahí. Bórralo con Win+V → 'Borrar todo'."))
            if specs is None:
                sys.exit("Cancelado: no se guardó nada.")
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        sys.exit(f"Datos inválidos: {e}")

    if db is None:
        db, created = vault.open_or_create(loc)
    saved = []
    for spec in specs:
        if vault.find(db, spec.name) is not None:
            a = input(f"  La conexión '{spec.name}' ya existe. ¿Reemplazarla? [s/N]: ").strip().lower()
            if a not in ("s", "si", "sí", "y"):
                continue
        vault.store(db, spec)
        saved.append(spec.name)
        spec.user = spec.password = ""
    db.save()
    all_names = [e.title for e in db.root_group.entries]
    del db
    info(_c("32", f"{'Bóveda creada' if created else 'Bóveda actualizada'}: {', '.join(saved) or '(sin cambios)'}"))
    try:
        vault.register(loc, args.vault or "sqlmcp", all_names)
    except OSError as e:
        info(_c("33", f"No se pudo actualizar el registro de bóvedas ({vault.REGISTRY}): {e}"))
    if src:
        vault.shred(src)
        info(_c("32", f"{src} sobrescrito con ceros y borrado."))
        print(_c("33", "  Si lo editaste con un editor que guarda respaldos (Notepad de Windows 11, VS Code…),\n"
                       "  puede quedar una copia en su caché dentro de tu perfil."))
    if not then_start:
        flag = "" if mode == "secure" else " -Insecure"
        print(f"\nArranca el broker con: broker\\start-broker.ps1{flag}"
              + (f" -Vault {args.vault}" if args.vault else ""))


def main() -> None:
    ap = argparse.ArgumentParser(description="Broker de conexiones SQL Server para sqlmcp.")
    ap.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    ap.add_argument("--check", action="store_true", help="solo verifica la instalación y sale (0 = protegida)")
    ap.add_argument("--vault-mode", choices=["auto", "secure", "insecure"], help="qué bóveda usar (default: auto)")
    ap.add_argument("--vault", help="nombre de la bóveda (default: sqlmcp)")
    ap.add_argument("--connection", help="solo estas conexiones, separadas por coma (default: todas)")
    ap.add_argument("--new-vault", action="store_true", help="crea la bóveda o le agrega conexiones")
    ap.add_argument("--from", dest="import_file", help="con --new-vault: importar desde un .toml y borrarlo")
    ap.add_argument("--console", action="store_true", help="con --new-vault: preguntar en la consola en vez de la ventana")
    ap.add_argument("--create-if-missing", choices=["secure", "insecure"], help=argparse.SUPPRESS)
    ap.add_argument("--list-vaults", action="store_true", help="lista las bóvedas (registro + disco) y sale")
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
    print(_c("1", "sqlmcp-broker") + _c("90", f"  · config: {config if config.exists() else '(sin config, valores por defecto)'}"))
    if args.check:
        broker.report_installation(verbose=True)
        sys.exit(0 if broker.secure else 1)
    if _is_admin():
        info(_c("32", "Corriendo ELEVADO: un proceso sin elevar (Claude) no puede leer la memoria de este."))
    else:
        info(_c("33", "Corriendo SIN elevar: otro proceso tuyo podría leer la memoria de este."))
    broker.report_installation()
    try:
        broker.location = broker.resolve_vault(args.vault_mode, args.vault)
    except VaultMissing:
        if args.create_if_missing:
            mode = args.create_if_missing
        else:
            info(_c("33;1", "Todavía no hay bóveda."))
            _flush_keys()
            while True:
                a = input("¿Crear una bóveda ahora? [S: segura, I: insegura, N: no]: ").strip().lower()
                if a in ("s", "i", "n"):
                    break
            if a == "n":
                sys.exit(r"Sin bóveda no hay conexiones. Créala con: broker\start-broker.ps1 -NewVault")
            mode = "secure" if a == "s" else "insecure"
        if mode == "secure" and not _is_admin():
            _relaunch_elevated_creating_secure(args)
            return
        args.vault_mode = mode
        new_vault(args, then_start=True)
        broker.location = broker.resolve_vault(mode, args.vault)
    if args.connection:
        broker.only = [c.strip() for c in args.connection.split(",") if c.strip()]
    if broker.check_vault():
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
