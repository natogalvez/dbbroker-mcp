"""Conservative T-SQL classification: could this write?

When in doubt, it counts as a write (that only costs a confirmation).
Besides, the broker runs reads inside a transaction that is ALWAYS
rolled back, so a false negative here doesn't persist transactional changes.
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

# Words a read-only batch may start with.
READ_STARTERS = frozenset({"SELECT", "WITH", "DECLARE", "SET", "PRINT", "IF", "BEGIN"})

_WORD = re.compile(r"[A-Za-z_@#][A-Za-z0-9_@#$]*")


def _strip(sql: str) -> str:
    """Removes comments, string literals and [..] / ".." identifiers.
    That way a column named [Delete] or the text 'drop' don't trigger false positives,
    and a comment can't hide anything."""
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
                    if i + 1 < n and sql[i + 1] == close:  # escaped: '' or ]] or ""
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
    """Empty list = read. Otherwise, the reasons it is treated as a write."""
    words = [w.upper() for w in _WORD.findall(_strip(sql))]
    if not words:
        return []
    reasons = sorted({w for w in words if w in WRITE_KEYWORDS})
    procs = sorted({w for w in words if w.startswith(("SP_", "XP_"))})
    reasons += procs
    if not reasons and words[0] not in READ_STARTERS:
        # e.g. a batch that starts with a procedure name executes it.
        reasons.append(f"starts with '{words[0]}'")
    return reasons
