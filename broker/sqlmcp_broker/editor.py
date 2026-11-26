"""Ventana de edición propia para -NewVault: como un Notepad, pero sin archivo y sin caché.

Lo que escribes o pegas va de la ventana a la memoria del broker y de ahí a la bóveda; nunca se escribe
en disco. Corre dentro del broker (elevado), así que un proceso sin elevar no puede leer su contenido
ni mandarle teclas. Al cerrarla se vacía el portapapeles, por si pegaste un connection string.
"""

from __future__ import annotations

import ctypes
import json
import re
import time
import tomllib
import winreg

from . import vault

# "clave = valor" con el valor entre comillas, número o booleano: es TOML, no un connection string
_ASSIGNMENT = re.compile(r"""^[A-Za-z_]+\s*=\s*(['"]|\d|true\b|false\b)""", re.IGNORECASE)

TEMPLATE = """\
# Pega aquí un connection string (ODBC o ADO.NET) y pon el nombre de la conexión arriba,
# o llena una o más conexiones con este formato (las líneas con # se ignoran).
# Para UNA conexión puedes omitir el [connections.x]: usa el nombre de arriba.
#
# [connections.dev]
# server = 'srv\\INSTANCIA'
# port = 1433                      # opcional
# database = 'MiBase'
# user = 'usuario'
# password = 'clave'
# trust_server_certificate = true  # si el certificado es autofirmado
#
# [connections.prod]
# connection_string = 'Server=...;Database=...;User Id=...;Password=...'

"""


def parse_editor_text(text: str, name: str) -> list[vault.ConnSpec]:
    """TOML con [connections.*], o un connection string suelto (usa `name`)."""
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#")).strip()
    if not body:
        raise ValueError("no escribiste ninguna conexión")
    if "[connections." in body:
        return vault.parse_import(body)
    name = name.strip()
    if not name:
        raise ValueError("escribe el nombre de la conexión (arriba)")
    if _ASSIGNMENT.match(body):
        # campos sueltos sin encabezado (server = '...', connection_string = '...'): usan el nombre de arriba.
        # "Server=1.2.3.4,1433;..." también empieza así, pero no es TOML válido: sigue como connection string.
        wrapped = f"[connections.{json.dumps(name)}]\n{body}"
        try:
            tomllib.loads(wrapped)
        except tomllib.TOMLDecodeError:
            pass
        else:
            return vault.parse_import(wrapped)
    cs = " ".join(body.split("\n")).strip()
    if len(cs) >= 2 and cs[0] == cs[-1] and cs[0] in "'\"":
        cs = cs[1:-1]  # connection string pegado con comillas
    spec = vault.parse_connection_string(name, cs)
    spec.validate()
    return [spec]


def clear_clipboard() -> None:
    u32 = ctypes.windll.user32
    for _ in range(10):  # otro programa puede tenerlo abierto un instante
        if u32.OpenClipboard(None):
            try:
                u32.EmptyClipboard()
            finally:
                u32.CloseClipboard()
            return
        time.sleep(0.05)


def clipboard_history_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Clipboard") as k:
            return winreg.QueryValueEx(k, "EnableClipboardHistory")[0] == 1
    except OSError:
        return False


def edit_connections(title: str = "sqlmcp · nueva conexión", _autofill: tuple[str, str] | None = None) -> list[vault.ConnSpec] | None:
    """Abre la ventana. Devuelve las conexiones, o None si se cancela. `_autofill` (nombre, texto) es para pruebas."""
    import tkinter as tk
    from tkinter import font

    result: dict = {"specs": None}
    root = tk.Tk()
    root.title(title)
    root.attributes("-topmost", True)
    root.minsize(640, 360)
    mono = font.Font(family="Consolas", size=11)

    top = tk.Frame(root, padx=10, pady=8)
    top.pack(fill="x")
    tk.Label(top, text="Nombre de la conexión (si no usas [connections.x]):").pack(side="left")
    name_var = tk.StringVar(value="dev")
    tk.Entry(top, textvariable=name_var, width=20, font=mono).pack(side="left", padx=8)

    txt = tk.Text(root, wrap="none", font=mono, undo=True, height=20, width=96)
    txt.pack(fill="both", expand=True, padx=10)
    txt.insert("1.0", TEMPLATE)
    txt.mark_set("insert", "end")

    bottom = tk.Frame(root, padx=10, pady=8)
    bottom.pack(fill="x")
    err = tk.Label(bottom, text="", fg="#c00", anchor="w", justify="left", wraplength=520)
    err.pack(side="left", fill="x", expand=True)

    def close() -> None:
        txt.delete("1.0", "end")
        clear_clipboard()
        root.destroy()

    def save() -> None:
        try:
            result["specs"] = parse_editor_text(txt.get("1.0", "end"), name_var.get())
        except Exception as e:  # noqa: BLE001 - el error se muestra en la ventana y se puede corregir
            err.config(text=str(e))
            return
        close()

    tk.Button(bottom, text="Cancelar", width=12, command=close).pack(side="right")
    tk.Button(bottom, text="Guardar", width=12, command=save).pack(side="right", padx=8)
    root.protocol("WM_DELETE_WINDOW", close)
    root.bind("<Control-s>", lambda _e: save())

    if _autofill:
        name_var.set(_autofill[0])
        txt.insert("end", _autofill[1])
        root.after(300, save)

    root.lift()
    root.focus_force()
    txt.focus_set()
    root.mainloop()
    return result["specs"]
