"""Lectura de usuario/clave desde un .kdbx. Solo lo usa el broker.

backend "pykeepass" (default): abre el .kdbx dentro del propio broker; la master password no sale
                               del proceso. La librería vive en el entorno instalado del broker.
backend "cli":                 usa keepassxc-cli (la master password va por stdin, nunca por argv).
"""

from __future__ import annotations

import subprocess


def _split(entry: str) -> list[str]:
    parts = [p for p in entry.strip("/").split("/") if p]
    if not parts:
        raise ValueError("keepass_entry vacío")
    return parts


def read_lib(kp: dict, master: str, entries: list[str]) -> dict[str, tuple[str, str]]:
    from pykeepass import PyKeePass  # import tardío: el MCP nunca carga esto

    try:
        db = PyKeePass(kp["database"], password=master, keyfile=kp.get("key_file") or None)
    except Exception as e:  # noqa: BLE001 - CredentialsError, archivo inexistente, etc.
        name = type(e).__name__
        if name == "CredentialsError":
            raise RuntimeError("master password o key file incorrectos") from None
        raise RuntimeError(f"no se pudo abrir el .kdbx ({name}: {e})") from None
    out: dict[str, tuple[str, str]] = {}
    try:
        for entry in entries:
            e = db.find_entries(path=_split(entry))
            if e is None:
                raise RuntimeError(f"no existe la entrada '{entry}' en el .kdbx (usa la ruta completa: Grupo/Entrada)")
            out[entry] = (e.username or "", e.password or "")
    finally:
        del db
    return out


def read_cli(kp: dict, master: str, entries: list[str]) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for entry in entries:
        cmd = [kp["cli"], "show", "-q", "-s", "-a", "UserName", "-a", "Password"]
        if kp.get("key_file"):
            cmd += ["-k", kp["key_file"]]
        cmd += [kp["database"], entry]
        r = subprocess.run(
            cmd,
            input=(master + "\n").encode("utf-8"),
            capture_output=True,
            timeout=60,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace").strip()
            raise RuntimeError(f"keepassxc-cli falló para '{entry}': {err}")
        lines = r.stdout.decode("utf-8").split("\n")
        if len(lines) < 2:
            raise RuntimeError(f"keepassxc-cli no devolvió usuario y clave para '{entry}'")
        out[entry] = (lines[0].rstrip("\r"), lines[1].rstrip("\r"))
    return out


def read(kp: dict, master: str, entries: list[str]) -> dict[str, tuple[str, str]]:
    backend = kp.get("backend", "pykeepass")
    if backend == "pykeepass":
        return read_lib(kp, master, entries)
    if backend == "cli":
        return read_cli(kp, master, entries)
    raise ValueError("[keepass] backend debe ser 'pykeepass' o 'cli'")
