"""Clasificación conservadora de T-SQL: ¿esto podría escribir?

Ante la duda, se considera escritura (solo cuesta una confirmación).
Además, el broker ejecuta las lecturas dentro de una transacción que SIEMPRE
se revierte, así que un falso negativo aquí no persiste cambios transaccionales.
"""

from __future__ import annotations

import re

WRITE_KEYWORDS = frozenset(
    """
    INSERT UPDATE DELETE MERGE TRUNCATE DROP CREATE ALTER RENAME
    EXEC EXECUTE GRANT REVOKE DENY INTO BACKUP RESTORE DBCC BULK
    OPENROWSET OPENQUERY OPENDATASOURCE OPENXML SHUTDOWN KILL RECONFIGURE
    WRITETEXT UPDATETEXT SEND RECEIVE ENABLE DISABLE USE COMMIT SAVE
    """.split()
)

# Palabras con las que puede empezar un batch de solo lectura.
READ_STARTERS = frozenset({"SELECT", "WITH", "DECLARE", "SET", "PRINT", "IF", "BEGIN"})

_WORD = re.compile(r"[A-Za-z_@#][A-Za-z0-9_@#$]*")


def _strip(sql: str) -> str:
    """Quita comentarios, literales de texto e identificadores [..] / "..".
    Así una columna llamada [Delete] o el texto 'drop' no disparan falsos positivos,
    y un comentario no puede esconder nada."""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j
            out.append(" ")
        elif sql.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if sql.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif sql.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            out.append(" ")
        elif sql[i] in "'[\"":
            close = "]" if sql[i] == "[" else sql[i]
            ident = sql[i] != "'"
            i += 1
            while i < n:
                if sql[i] == close:
                    if i + 1 < n and sql[i + 1] == close:  # escapado: '' o ]] o ""
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" _ident_ " if ident else " ")
        else:
            out.append(sql[i])
            i += 1
    return "".join(out)


def write_reasons(sql: str) -> list[str]:
    """Lista vacía = lectura. Si no, los motivos por los que se trata como escritura."""
    words = [w.upper() for w in _WORD.findall(_strip(sql))]
    if not words:
        return []
    reasons = sorted({w for w in words if w in WRITE_KEYWORDS})
    procs = sorted({w for w in words if w.startswith(("SP_", "XP_"))})
    reasons += procs
    if not reasons and words[0] not in READ_STARTERS:
        # p.ej. un batch que empieza con el nombre de un procedimiento lo ejecuta.
        reasons.append(f"empieza con '{words[0]}'")
    return reasons
