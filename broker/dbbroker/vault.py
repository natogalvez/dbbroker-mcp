"""Connection vault: a .kdbx (KeePass) file unlocked with a key file, with no password to type.

Each entry is one connection: title = connection name (dev, prod…), UserName/Password = credentials,
and custom attributes for the rest (type, server, port, database, encryption…).

Locations (-Secure / -Insecure):
  secure   → C:\\ProgramData\\dbbroker-vault  (only SYSTEM and Administrators can READ it; Claude can't)
  insecure → broker\\vault                  (any process running as you can read it)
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
DEFAULT_NAME = "default"
SECURE_DIR_NAME = "dbbroker-vault"
# Names used before the project was renamed (sqlmcp → dbbroker); migrate_legacy() moves them over.
LEGACY_SECURE_DIR_NAME = "sqlmcp-vault"
LEGACY_DEFAULT_NAME = "sqlmcp"
SUPPORTED_TYPES = ("sqlserver",)
_ATTRS = ("type", "auth", "server", "port", "database", "encrypt", "trust_server_certificate", "options")


def _common_appdata() -> Path:
    """C:\\ProgramData via the API (not the environment variable, which the user can redefine)."""
    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x23, None, 0, buf) != 0:  # CSIDL_COMMON_APPDATA
        raise OSError("could not get the ProgramData folder")
    return Path(buf.value)


def vault_dir(mode: str) -> Path:
    if mode == "secure":
        return _common_appdata() / SECURE_DIR_NAME
    if mode == "insecure":
        return BROKER_ROOT / "vault"
    raise ValueError("vault mode: secure | insecure")


@dataclass
class VaultLocation:
    kdbx: Path
    key_file: Path | None
    mode: str  # secure | insecure | custom

    @classmethod
    def standard(cls, mode: str, name: str = DEFAULT_NAME) -> VaultLocation:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise ValueError("the vault name may only contain letters, digits, _ . -")
        d = vault_dir(mode)
        return cls(d / f"{name}.kdbx", d / f"{name}.keyx", mode)


# ---------------------------------------------------------------- connections


@dataclass
class ConnSpec:
    """One connection. `user`/`password` are secret; the rest is not."""

    name: str
    type: str = "sqlserver"
    auth: str = "sql"  # sql | windows
    server: str = ""
    port: int | None = None
    database: str | None = None
    encrypt: bool = True
    trust_server_certificate: bool = False
    options: str = ""  # extra ODBC options "Key=value;Key2=value2"
    user: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    def validate(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", self.name):
            raise ValueError(f"invalid connection name: '{self.name}' (letters, digits, _ . -)")
        if self.type not in SUPPORTED_TYPES:
            raise ValueError(f"[{self.name}] type '{self.type}' not supported (for now: {', '.join(SUPPORTED_TYPES)})")
        if not self.server:
            raise ValueError(f"[{self.name}] missing server")
        if self.auth == "sql" and not self.user:
            raise ValueError(f"[{self.name}] missing user")
        if self.auth not in ("sql", "windows"):
            raise ValueError(f"[{self.name}] auth must be sql | windows")


def _truthy(v: object) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "y", "mandatory", "strict", "sspi")


def _split_conn_string(cs: str) -> list[tuple[str, str]]:
    """Splits 'A=1;B={x;y};C="z"' honoring {} and quotes."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(cs)
    while i < n:
        while i < n and cs[i] in "; \t\r\n":
            i += 1
        if i >= n:
            break
        j = cs.find("=", i)
        if j < 0:
            raise ValueError(f"invalid connection string near: {cs[i:i + 20]!r}")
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
                    if i + 1 < n and cs[i + 1] == close:  # escaped: }} or "" or ''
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


def split_server(v: str) -> tuple[str, int | None]:
    """'host,1433' or 'host:1433' → ('host', 1433). Most tools write host:port, but SQL Server only
    understands the comma. IPv6 addresses and srv\\INSTANCE are left alone."""
    v = v.strip()
    m = re.fullmatch(r"(.+),\s*(\d+)", v) or re.fullmatch(r"([^:\\]+):(\d+)", v)
    return (m.group(1).strip(), int(m.group(2))) if m else (v, None)


def parse_connection_string(name: str, cs: str) -> ConnSpec:
    """Accepts ODBC (SERVER=…;UID=…) or ADO.NET (Data Source=…;User Id=…) format."""
    spec = ConnSpec(name=name)
    extra: list[str] = []
    for key, val in _split_conn_string(cs):
        k = key.lower()
        if k in ("server", "data source", "address", "addr", "network address"):
            spec.server, port = split_server(re.sub(r"^(tcp|np|lpc|admin):", "", val, flags=re.I))
            spec.port = port or spec.port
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
        raise ValueError("no connection found: there is no [connections.<name>] section")
    specs = []
    for name, c in conns.items():
        if c.get("connection_string"):
            s = parse_connection_string(name, c["connection_string"])
            s.type = c.get("type", s.type)
        else:
            server, port = split_server(str(c.get("server", "")))
            s = ConnSpec(
                name=name,
                type=c.get("type", "sqlserver"),
                auth=c.get("auth", "sql"),
                server=server,
                port=int(c["port"]) if c.get("port") else port,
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
    """Console prompts. Secrets (password or full connection string) are typed hidden."""

    def ask(q: str, default: str = "") -> str:
        a = input(f"  {q}{f' [{default}]' if default else ''}: ").strip()
        return a or default

    def yes(q: str, default: bool) -> bool:
        a = input(f"  {q} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        return default if not a else a in ("y", "yes")

    specs: list[ConnSpec] = []
    while True:
        print()
        name = ask("Connection name (e.g. dev, prod)")
        typ = ask("Type", "sqlserver")
        if yes("Paste a full connection string? (typed hidden)", False):
            s = parse_connection_string(name, getpass.getpass("  Connection string (hidden): "))
            s.type = typ
        else:
            s = ConnSpec(name=name, type=typ)
            s.server = ask("Server (e.g. srv\\INSTANCE or host)")
            port = ask("Port (empty = default)")
            s.port = int(port) if port else None
            s.database = ask("Database (empty = the user's default)") or None
            if yes("Windows authentication (no user/password)?", False):
                s.auth = "windows"
            else:
                s.user = ask("User")
                s.password = getpass.getpass("  Password (hidden): ")
            s.encrypt = yes("Encrypt the connection?", True)
            s.trust_server_certificate = yes("Trust a self-signed certificate?", False)
        s.validate()
        specs.append(s)
        if not yes("Add another connection?", False):
            return specs


# ---------------------------------------------------------------- .kdbx


def _sys32() -> Path:
    buf = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
    return Path(buf.value)


# Owner Administrators; protected DACL (nothing inherited) with full control for SYSTEM and Administrators only,
# inherited by everything inside.
VAULT_DIR_SDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


def set_security(path: Path, sddl: str) -> None:
    """Replaces the owner (if the SDDL has O:) and the WHOLE DACL of `path` in one call: no ACE survives,
    whoever it was for, and there is no moment with looser permissions in between."""
    from ctypes import wintypes

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    adv.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    adv.GetSecurityDescriptorOwner.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    adv.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.LocalFree.argtypes = [ctypes.c_void_p]

    psd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(psd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        dacl, owner = ctypes.c_void_p(), ctypes.c_void_p()
        if not adv.GetSecurityDescriptorDacl(psd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        adv.GetSecurityDescriptorOwner(psd, ctypes.byref(owner), ctypes.byref(defaulted))
        # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION (+ OWNER_SECURITY_INFORMATION)
        flags = 0x4 | 0x80000000 | (0x1 if owner.value else 0)
        rc = adv.SetNamedSecurityInfoW(str(path), 1, flags, owner, None, dacl, None)  # 1 = SE_FILE_OBJECT
        if rc:
            raise ctypes.WinError(rc)
    finally:
        k32.LocalFree(psd)


def protect_dir(d: Path) -> None:
    """Folder that only SYSTEM and Administrators can read or write (requires elevation).

    Takes full control of the folder: its owner and permissions are REPLACED (not edited), so leftovers
    such as an explicit entry for your user are wiped instead of making -NewVault fail."""
    d.mkdir(parents=True, exist_ok=True)
    icacls = str(_sys32() / "icacls.exe")
    if any(d.iterdir()):
        r = subprocess.run([icacls, str(d / "*"), "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"],
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            raise RuntimeError(f"icacls failed: {r.stdout.decode('utf-8', 'replace')}{r.stderr.decode('utf-8', 'replace')}")
    set_security(d, VAULT_DIR_SDDL)
    if any(d.iterdir()):
        # existing contents drop their own entries and inherit from the folder again
        # (this also repairs files left with no permissions)
        r = subprocess.run([icacls, str(d / "*"), "/reset", "/T", "/C", "/Q"],
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            raise RuntimeError(f"icacls failed: {r.stdout.decode('utf-8', 'replace')}{r.stderr.decode('utf-8', 'replace')}")


def legacy_secure_dir() -> Path:
    return _common_appdata() / LEGACY_SECURE_DIR_NAME


def migrate_legacy(elevated: bool) -> list[str]:
    """Moves vaults from before the rename (sqlmcp → dbbroker): the secure folder sqlmcp-vault → dbbroker-vault,
    and the default vault sqlmcp.kdbx/.keyx → default.kdbx/.keyx. Returns what it did, for the broker window.
    Without elevation it can't touch the secure folder (it returns nothing for it)."""
    done: list[str] = []
    old, new = legacy_secure_dir(), vault_dir("secure")
    if elevated and old.exists():
        if new.exists():
            done.append(f"Both {old} and {new} exist: {old} was left as is. Move its vaults over by hand.")
        else:
            old.rename(new)
            protect_dir(new)
            done.append(f"Secure vault folder moved: {old} → {new}")
    reg = load_registry()
    reg_changed = False
    for mode in ("insecure", "secure"):
        if mode == "secure" and not elevated:
            continue
        d = vault_dir(mode)
        src, dst = d / f"{LEGACY_DEFAULT_NAME}.kdbx", d / f"{DEFAULT_NAME}.kdbx"
        if not src.exists() or dst.exists():
            continue
        src.rename(dst)
        key_src = d / f"{LEGACY_DEFAULT_NAME}.keyx"
        if key_src.exists():
            key_src.rename(d / f"{DEFAULT_NAME}.keyx")
        done.append(f"Vault '{LEGACY_DEFAULT_NAME}' ({mode}) renamed to '{DEFAULT_NAME}'.")
        entry = reg.get("vaults", {}).pop(f"{mode}:{LEGACY_DEFAULT_NAME}", None)
        if entry is not None:
            entry["name"] = DEFAULT_NAME
            reg["vaults"].setdefault(f"{mode}:{DEFAULT_NAME}", entry)
            reg_changed = True
    if reg_changed:
        REGISTRY.write_text(json.dumps(reg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return done


def open_or_create(loc: VaultLocation, password: str | None = None):
    from pykeepass import PyKeePass, create_database

    if loc.kdbx.exists():
        keyfile = str(loc.key_file) if loc.key_file else None
        for attempt in range(10):
            try:
                return PyKeePass(str(loc.kdbx), password=password, keyfile=keyfile), False
            except PermissionError:
                # on Windows, "in use by another process" also shows up as PermissionError (antivirus, KeePassXC…)
                if attempt == 9:
                    raise PermissionError(
                        f"could not open {loc.kdbx.name}: another program has it open (another broker, "
                        "KeePassXC, the antivirus?) or permissions are missing. Close it and try again."
                    ) from None
                time.sleep(0.5)
    if loc.key_file is None:
        raise ValueError("a new vault needs a key file")
    loc.kdbx.parent.mkdir(parents=True, exist_ok=True)
    if not loc.key_file.exists():
        loc.key_file.write_bytes(secrets.token_bytes(32))  # 32-byte binary key file (KeePass format)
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
            raise RuntimeError("wrong key file or vault password") from None
        raise RuntimeError(f"could not open the vault {loc.kdbx} ({type(e).__name__}: {e})") from None
    out: dict[str, ConnSpec] = {}
    try:
        for e in db.root_group.entries:
            if names and e.title not in names:
                continue
            p = e.custom_properties or {}
            port = p.get("port") or ""
            server, server_port = split_server(p.get("server") or e.url or "")  # entries saved before host:port support
            out[e.title] = ConnSpec(
                name=e.title,
                type=p.get("type") or "sqlserver",
                auth=p.get("auth") or "sql",
                server=server,
                port=int(port) if port.isdigit() else server_port,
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
            raise RuntimeError(f"the vault does not contain the connections: {', '.join(missing)}")
    return out


# ---------------------------------------------------------------- vault registry
# broker\config\vaults.json: informational only (name, mode, connection names, dates).
# On purpose it does NOT store paths: to find a vault you have to go look for it.
# The broker does NOT use it to open vaults; if it gets tampered with, the worst case is a wrong listing.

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
    """Registry + vaults found on disk. `status`: ok | missing | unverified | unregistered."""
    rows: dict[str, dict] = {}
    for key, v in load_registry().get("vaults", {}).items():
        rows[key] = {k: val for k, val in v.items() if k != "path"}
    found: dict[str, Path] = {}
    for mode in ("insecure", "secure"):
        d = vault_dir(mode)
        if mode == "secure" and not elevated:
            continue  # without elevation you can't see inside the secure folder (that's the point)
        try:
            for f in d.glob("*.kdbx"):
                found[f"{mode}:{f.stem}"] = f
        except OSError:
            pass
    for key, row in rows.items():
        if row.get("mode") == "secure" and not elevated:
            row["status"] = "unverified (requires elevation)" if vault_dir("secure").exists() else "missing"
        else:
            row["status"] = "ok" if key in found else "missing"
    for key, f in found.items():
        if key not in rows:
            mode, name = key.split(":", 1)
            rows[key] = {"name": name, "mode": mode, "connections": [], "status": "unregistered"}
    return sorted(rows.values(), key=lambda r: (r.get("mode", ""), r.get("name", "")))


def shred(path: Path) -> None:
    """Overwrites with zeros and deletes (no recycle bin). On an SSD there is no physical erase guarantee."""
    size = path.stat().st_size
    with path.open("r+b") as f:
        f.write(b"\0" * size)
        f.flush()
        os.fsync(f.fileno())
    path.unlink()
