"""Bóveda de conexiones: un .kdbx (KeePass) que se abre con un key file, sin contraseña que escribir.

Cada entrada es una conexión: título = nombre de la conexión (dev, prod…), UserName/Password = credenciales
y atributos propios con el resto (tipo, servidor, puerto, base, cifrado…).

Ubicaciones (-Secure / -Insecure):
  secure   → C:\\ProgramData\\sqlmcp-vault  (solo SYSTEM y Administradores pueden LEER; Claude no)
  insecure → broker\\vault                  (cualquier proceso de tu usuario puede leerla)
"""

from __future__ import annotations

import ctypes
import getpass
import json
import os
import re
import secrets
import subprocess
import time
import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

BROKER_ROOT = Path(__file__).resolve().parent.parent
SUPPORTED_TYPES = ("sqlserver",)
_ATTRS = ("type", "auth", "server", "port", "database", "encrypt", "trust_server_certificate", "options")


def _common_appdata() -> Path:
    """C:\\ProgramData vía API (no la variable de entorno, que el usuario puede redefinir)."""
    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x23, None, 0, buf) != 0:  # CSIDL_COMMON_APPDATA
        raise OSError("no se pudo obtener la carpeta ProgramData")
    return Path(buf.value)


def vault_dir(mode: str) -> Path:
    if mode == "secure":
        return _common_appdata() / "sqlmcp-vault"
    if mode == "insecure":
        return BROKER_ROOT / "vault"
    raise ValueError("modo de bóveda: secure | insecure")


@dataclass
class VaultLocation:
    kdbx: Path
    key_file: Path | None
    mode: str  # secure | insecure | custom

    @classmethod
    def standard(cls, mode: str, name: str = "sqlmcp") -> VaultLocation:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise ValueError("el nombre de la bóveda solo puede tener letras, números, _ . -")
        d = vault_dir(mode)
        return cls(d / f"{name}.kdbx", d / f"{name}.keyx", mode)


# ---------------------------------------------------------------- conexiones


@dataclass
class ConnSpec:
    """Una conexión. `user`/`password` son secretos; el resto no."""

    name: str
    type: str = "sqlserver"
    auth: str = "sql"  # sql | windows
    server: str = ""
    port: int | None = None
    database: str | None = None
    encrypt: bool = True
    trust_server_certificate: bool = False
    options: str = ""  # opciones ODBC extra "Clave=valor;Clave2=valor2"
    user: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    def validate(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", self.name):
            raise ValueError(f"nombre de conexión inválido: '{self.name}' (letras, números, _ . -)")
        if self.type not in SUPPORTED_TYPES:
            raise ValueError(f"[{self.name}] type '{self.type}' no soportado (por ahora: {', '.join(SUPPORTED_TYPES)})")
        if not self.server:
            raise ValueError(f"[{self.name}] falta el servidor")
        if self.auth == "sql" and not self.user:
            raise ValueError(f"[{self.name}] falta el usuario")
        if self.auth not in ("sql", "windows"):
            raise ValueError(f"[{self.name}] auth debe ser sql | windows")


def _truthy(v: object) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "si", "sí", "s", "y", "mandatory", "strict", "sspi")


def _split_conn_string(cs: str) -> list[tuple[str, str]]:
    """Separa 'A=1;B={x;y};C="z"' respetando {} y comillas."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(cs)
    while i < n:
        while i < n and cs[i] in "; \t\r\n":
            i += 1
        if i >= n:
            break
        j = cs.find("=", i)
        if j < 0:
            raise ValueError(f"connection string inválido cerca de: {cs[i:i + 20]!r}")
        key = cs[i:j].strip()
        i = j + 1
        while i < n and cs[i] in " \t":
            i += 1
        if i < n and cs[i] in "{\"'":
            close = "}" if cs[i] == "{" else cs[i]
            i += 1
            buf = []
            while i < n:
                if cs[i] == close:
                    if i + 1 < n and cs[i + 1] == close:  # escapado: }} o "" o ''
                        buf.append(close)
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(cs[i])
                i += 1
            val = "".join(buf)
            k = cs.find(";", i)
            i = n if k < 0 else k + 1
        else:
            k = cs.find(";", i)
            val = cs[i:] if k < 0 else cs[i:k]
            i = n if k < 0 else k + 1
            val = val.strip()
        out.append((key, val))
    return out


_DROP = {"driver", "persist security info", "pooling", "max pool size", "min pool size", "multipleactiveresultsets",
         "connect timeout", "connection timeout", "timeout", "provider"}
_RENAME = {"application intent": "ApplicationIntent", "applicationintent": "ApplicationIntent",
           "multi subnet failover": "MultiSubnetFailover", "multisubnetfailover": "MultiSubnetFailover",
           "application name": "APP", "app": "APP", "failover partner": "Failover_Partner"}


def parse_connection_string(name: str, cs: str) -> ConnSpec:
    """Acepta formato ODBC (SERVER=…;UID=…) o ADO.NET (Data Source=…;User Id=…)."""
    spec = ConnSpec(name=name)
    extra: list[str] = []
    for key, val in _split_conn_string(cs):
        k = key.lower()
        if k in ("server", "data source", "address", "addr", "network address"):
            v = re.sub(r"^(tcp|np|lpc|admin):", "", val, flags=re.I)
            if "," in v:
                v, port = v.rsplit(",", 1)
                spec.port = int(port)
            spec.server = v
        elif k in ("database", "initial catalog"):
            spec.database = val
        elif k in ("uid", "user id", "user", "userid", "username"):
            spec.user = val
        elif k in ("pwd", "password"):
            spec.password = val
        elif k in ("trusted_connection", "integrated security"):
            if _truthy(val):
                spec.auth = "windows"
        elif k == "encrypt":
            spec.encrypt = _truthy(val)
        elif k in ("trustservercertificate", "trust server certificate"):
            spec.trust_server_certificate = _truthy(val)
        elif k in _DROP:
            continue
        else:
            extra.append(f"{_RENAME.get(k, key)}={val}")
    spec.options = ";".join(extra)
    return spec


def parse_import(text: str) -> list[ConnSpec]:
    data = tomllib.loads(text)
    conns = data.get("connections") or {}
    if not conns:
        raise ValueError("el archivo no tiene ninguna sección [connections.<nombre>]")
    specs = []
    for name, c in conns.items():
        if c.get("connection_string"):
            s = parse_connection_string(name, c["connection_string"])
            s.type = c.get("type", s.type)
        else:
            s = ConnSpec(
                name=name,
                type=c.get("type", "sqlserver"),
                auth=c.get("auth", "sql"),
                server=c.get("server", ""),
                port=int(c["port"]) if c.get("port") else None,
                database=c.get("database"),
                encrypt=bool(c.get("encrypt", True)),
                trust_server_certificate=bool(c.get("trust_server_certificate", False)),
                options=c.get("options", ""),
                user=c.get("user", ""),
                password=c.get("password", ""),
            )
        s.validate()
        specs.append(s)
    return specs


def ask_connections() -> list[ConnSpec]:
    """Preguntas en consola. Lo secreto (clave o connection string completo) se escribe oculto."""

    def ask(q: str, default: str = "") -> str:
        a = input(f"  {q}{f' [{default}]' if default else ''}: ").strip()
        return a or default

    def yes(q: str, default: bool) -> bool:
        a = input(f"  {q} [{'S/n' if default else 's/N'}]: ").strip().lower()
        return default if not a else a in ("s", "si", "sí", "y", "yes")

    specs: list[ConnSpec] = []
    while True:
        print()
        name = ask("Nombre de la conexión (ej. dev, prod)")
        typ = ask("Tipo", "sqlserver")
        if yes("¿Pegar un connection string completo? (se escribe oculto)", False):
            s = parse_connection_string(name, getpass.getpass("  Connection string (oculto): "))
            s.type = typ
        else:
            s = ConnSpec(name=name, type=typ)
            s.server = ask("Servidor (ej. srv\\INSTANCIA o host)")
            port = ask("Puerto (vacío = el default)")
            s.port = int(port) if port else None
            s.database = ask("Base de datos (vacío = la default del usuario)") or None
            if yes("¿Autenticación de Windows (sin usuario/clave)?", False):
                s.auth = "windows"
            else:
                s.user = ask("Usuario")
                s.password = getpass.getpass("  Clave (oculta): ")
            s.encrypt = yes("¿Cifrar la conexión (Encrypt)?", True)
            s.trust_server_certificate = yes("¿Confiar en certificado autofirmado?", False)
        s.validate()
        specs.append(s)
        if not yes("¿Agregar otra conexión?", False):
            return specs


# ---------------------------------------------------------------- .kdbx


def _sys32() -> Path:
    buf = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
    return Path(buf.value)


def protect_dir(d: Path) -> None:
    """Carpeta que solo SYSTEM y Administradores pueden leer o escribir (requiere elevación)."""
    d.mkdir(parents=True, exist_ok=True)
    icacls = str(_sys32() / "icacls.exe")
    steps = [
        [str(d), "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"],
        # Solo en la carpeta: aplicado con /T a un ARCHIVO, (OI)(CI) no le da nada y lo deja sin permisos
        # (ni un administrador podía abrir la bóveda). Lo de adentro lo hereda.
        [str(d), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/C", "/Q"],
    ]
    if any(d.iterdir()):
        # lo que ya existe vuelve a heredar de la carpeta (repara también archivos que quedaron sin permisos)
        steps.append([str(d / "*"), "/reset", "/T", "/C", "/Q"])
    for args in steps:
        r = subprocess.run([icacls, *args], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            raise RuntimeError(f"icacls falló: {r.stdout.decode('utf-8', 'replace')}{r.stderr.decode('utf-8', 'replace')}")


def open_or_create(loc: VaultLocation, password: str | None = None):
    from pykeepass import PyKeePass, create_database

    if loc.kdbx.exists():
        keyfile = str(loc.key_file) if loc.key_file else None
        for intento in range(10):
            try:
                return PyKeePass(str(loc.kdbx), password=password, keyfile=keyfile), False
            except PermissionError:
                # en Windows, "en uso por otro proceso" también llega como PermissionError (antivirus, KeePassXC…)
                if intento == 9:
                    raise PermissionError(
                        f"no se pudo abrir {loc.kdbx.name}: otro programa la tiene abierta (¿otro broker, "
                        "KeePassXC, el antivirus?) o faltan permisos. Ciérralo y vuelve a intentar."
                    ) from None
                time.sleep(0.5)
    if loc.key_file is None:
        raise ValueError("una bóveda nueva necesita key file")
    loc.kdbx.parent.mkdir(parents=True, exist_ok=True)
    if not loc.key_file.exists():
        loc.key_file.write_bytes(secrets.token_bytes(32))  # key file binario de 32 bytes (formato KeePass)
    return create_database(str(loc.kdbx), password=password, keyfile=str(loc.key_file)), True


def find(db, name: str):
    return db.find_entries(title=name, group=db.root_group, recursive=False, first=True)


def store(db, spec: ConnSpec) -> None:
    e = find(db, spec.name)
    if e is None:
        e = db.add_entry(db.root_group, spec.name, spec.user or " ", spec.password or " ")
    e.username = spec.user
    e.password = spec.password
    for a in _ATTRS:
        v = getattr(spec, a)
        if isinstance(v, bool):
            v = "yes" if v else "no"
        e.set_custom_property(a, "" if v is None else str(v))


def read(loc: VaultLocation, password: str | None = None, names: list[str] | None = None) -> dict[str, ConnSpec]:
    from pykeepass import PyKeePass

    try:
        db = PyKeePass(str(loc.kdbx), password=password, keyfile=str(loc.key_file) if loc.key_file else None)
    except Exception as e:  # noqa: BLE001
        if type(e).__name__ == "CredentialsError":
            raise RuntimeError("key file o contraseña de la bóveda incorrectos") from None
        raise RuntimeError(f"no se pudo abrir la bóveda {loc.kdbx} ({type(e).__name__}: {e})") from None
    out: dict[str, ConnSpec] = {}
    try:
        for e in db.root_group.entries:
            if names and e.title not in names:
                continue
            p = e.custom_properties or {}
            port = p.get("port") or ""
            out[e.title] = ConnSpec(
                name=e.title,
                type=p.get("type") or "sqlserver",
                auth=p.get("auth") or "sql",
                server=p.get("server") or e.url or "",
                port=int(port) if port.isdigit() else None,
                database=p.get("database") or None,
                encrypt=_truthy(p.get("encrypt", "yes")),
                trust_server_certificate=_truthy(p.get("trust_server_certificate", "no")),
                options=p.get("options") or "",
                user=e.username or "",
                password=e.password or "",
            )
    finally:
        del db
    if names:
        missing = [n for n in names if n not in out]
        if missing:
            raise RuntimeError(f"la bóveda no tiene las conexiones: {', '.join(missing)}")
    return out


# ---------------------------------------------------------------- registro de bóvedas
# broker\config\vaults.json: solo informativo (nombre, modo, nombres de conexiones, fechas).
# A propósito NO guarda rutas: para encontrar una bóveda hay que ir a buscarla.
# El broker NO lo usa para abrir bóvedas; si se altera, lo peor es un listado incorrecto.

REGISTRY = BROKER_ROOT / "config" / "vaults.json"


def load_registry() -> dict:
    try:
        return json.loads(REGISTRY.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"vaults": {}}


def register(loc: VaultLocation, name: str, connections: list[str]) -> None:
    reg = load_registry()
    key = f"{loc.mode}:{name}"
    now = datetime.now().isoformat(timespec="seconds")
    entry = reg.setdefault("vaults", {}).get(key) or {"created": now}
    entry.pop("path", None)
    entry.update(name=name, mode=loc.mode, connections=sorted(connections), updated=now)
    reg["vaults"][key] = entry
    REGISTRY.parent.mkdir(parents=True, exist_ok=True)
    REGISTRY.write_text(json.dumps(reg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def list_vaults(elevated: bool) -> list[dict]:
    """Registro + bóvedas encontradas en disco. `status`: ok | falta | sin verificar | no registrada."""
    rows: dict[str, dict] = {}
    for key, v in load_registry().get("vaults", {}).items():
        rows[key] = {k: val for k, val in v.items() if k != "path"}
    found: dict[str, Path] = {}
    for mode in ("insecure", "secure"):
        d = vault_dir(mode)
        if mode == "secure" and not elevated:
            continue  # sin elevar no se puede ver dentro de la carpeta segura (es la idea)
        try:
            for f in d.glob("*.kdbx"):
                found[f"{mode}:{f.stem}"] = f
        except OSError:
            pass
    for key, row in rows.items():
        if row.get("mode") == "secure" and not elevated:
            row["status"] = "sin verificar (requiere elevar)" if vault_dir("secure").exists() else "falta"
        else:
            row["status"] = "ok" if key in found else "falta"
    for key, f in found.items():
        if key not in rows:
            mode, name = key.split(":", 1)
            rows[key] = {"name": name, "mode": mode, "connections": [], "status": "no registrada"}
    return sorted(rows.values(), key=lambda r: (r.get("mode", ""), r.get("name", "")))


def shred(path: Path) -> None:
    """Sobrescribe con ceros y borra (sin papelera). En SSD no hay garantía física de borrado."""
    size = path.stat().st_size
    with path.open("r+b") as f:
        f.write(b"\0" * size)
        f.flush()
        os.fsync(f.fileno())
    path.unlink()
