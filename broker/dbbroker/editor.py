"""The broker's own editor window for -NewVault: like Notepad, but with no file and no cache.

What you type or paste goes from the window to the broker's memory and from there to the vault; it is
never written to disk. It runs inside the broker (elevated), so a non-elevated process can't read its
contents or send it keystrokes. Closing it clears the clipboard, in case you pasted a connection string.
"""

from __future__ import annotations

import ctypes
import json
import re
import time
import tomllib
import winreg

from . import vault

# "key = value" with a quoted, numeric or boolean value: it is TOML, not a connection string
_ASSIGNMENT = re.compile(r"""^[A-Za-z_]+\s*=\s*(['"]|\d|true\b|false\b)""", re.IGNORECASE)

TEMPLATE = """\
# Paste a connection string here (ODBC or ADO.NET) and put the connection name at the top,
# or fill in one or more connections using this format (lines starting with # are ignored).
# For ONE connection you can leave out [connections.x]: the name at the top is used.
#
# [connections.dev]
# server = 'srv\\INSTANCE'
# port = 1433                      # optional
# database = 'MyDatabase'
# user = 'username'
# password = 'password'
# trust_server_certificate = true  # if the certificate is self-signed
#
# [connections.prod]
# connection_string = 'Server=...;Database=...;User Id=...;Password=...'

"""


def parse_editor_text(text: str, name: str) -> list[vault.ConnSpec]:
    """TOML with [connections.*], or a bare connection string (uses `name`)."""
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#")).strip()
    if not body:
        raise ValueError("you didn't enter any connection")
    if "[connections." in body:
        return vault.parse_import(body)
    name = name.strip()
    if not name:
        raise ValueError("enter the connection name (at the top)")
    if _ASSIGNMENT.match(body):
        # bare fields with no header (server = '...', connection_string = '...'): use the name at the top.
        # "Server=1.2.3.4,1433;..." starts the same way but isn't valid TOML: it stays a connection string.
        wrapped = f"[connections.{json.dumps(name)}]\n{body}"
        try:
            tomllib.loads(wrapped)
        except tomllib.TOMLDecodeError:
            pass
        else:
            return vault.parse_import(wrapped)
    cs = " ".join(body.split("\n")).strip()
    if len(cs) >= 2 and cs[0] == cs[-1] and cs[0] in "'\"":
        cs = cs[1:-1]  # connection string pasted with quotes
    spec = vault.parse_connection_string(name, cs)
    spec.validate()
    return [spec]


def clear_clipboard() -> None:
    u32 = ctypes.windll.user32
    for _ in range(10):  # another program may hold it open for a moment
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


def edit_connections(title: str = "dbbroker · new connection", _autofill: tuple[str, str] | None = None) -> list[vault.ConnSpec] | None:
    """Opens the window. Returns the connections, or None if cancelled. `_autofill` (name, text) is for tests."""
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
    tk.Label(top, text="Connection name (if you don't use [connections.x]):").pack(side="left")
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
        except Exception as e:  # noqa: BLE001 - the error is shown in the window and can be fixed
            err.config(text=str(e))
            return
        close()

    tk.Button(bottom, text="Cancel", width=12, command=close).pack(side="right")
    tk.Button(bottom, text="Save", width=12, command=save).pack(side="right", padx=8)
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
