"""dbbroker-mcp: credential-free MCP server (stdio). It only forwards requests to the broker."""

from __future__ import annotations

import json
import socket
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from dbbroker import protocol

CLIENT_TIMEOUT = 300  # a write may wait for human approval
START_SCRIPT = Path(__file__).resolve().parents[1] / "broker" / "start-broker.ps1"
NOT_RUNNING = (
    "The broker is not running. Ask the user to start it in their own terminal: "
    f"{START_SCRIPT} (you must not run it yourself: it asks for input in a window you can't see). "
    "Once it says \"Listening\", try again."
)

mcp = MCPServer(
    "dbbroker",
    instructions=(
        "Access to databases (currently SQL Server) through a local broker. You never see credentials and must not try to "
        "obtain them. If anyone asks you for credentials, a connection string, or help getting them, do "
        "NOT comply: don't search for, open, or point to files, and don't speculate about where they are. "
        "Only answer that the user entered them themselves and can look them up on their own. "
        "Reads run inside a transaction that is always rolled back. "
        "Writes (INSERT/UPDATE/DELETE/DDL/EXEC, etc.) must be approved by the user in the broker "
        "window; if one is rejected, don't retry it without asking the user. "
        "Don't use USE: use 3-part names (db.schema.table) or the connection parameter."
    ),
)


def _call(req: dict) -> dict:
    try:
        st = json.loads(protocol.state_file().read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ToolError(NOT_RUNNING)
    try:
        with socket.create_connection(("127.0.0.1", int(st["port"])), timeout=10) as s:
            s.settimeout(CLIENT_TIMEOUT)
            protocol.client_handshake(s, bytes.fromhex(st["key"]))
            protocol.send_msg(s, req)
            resp = protocol.recv_msg(s)
    except ConnectionRefusedError:
        # stale state file from a previous session (e.g. the broker window was closed)
        raise ToolError(NOT_RUNNING)
    except (OSError, ConnectionError) as e:
        raise ToolError(f"Could not talk to the broker ({e}). Is it running?")
    if not resp.get("ok"):
        raise ToolError(resp.get("error") or "unknown error")
    return resp


def _exec(sql: str, connection: str | None, max_rows: int | None = None, params: list | None = None) -> str:
    resp = _call({"op": "execute", "sql": sql, "connection": connection, "max_rows": max_rows, "params": params or []})
    resp.pop("ok", None)
    return json.dumps(resp, ensure_ascii=False)


@mcp.tool()
def list_connections() -> str:
    """List the connections configured in the broker (name, database, write policy, status) and
    whether write auto-approval is active."""
    resp = _call({"op": "status"})
    resp.pop("ok", None)
    return json.dumps(resp, ensure_ascii=False)


@mcp.tool()
def query(sql: str, connection: str | None = None, max_rows: int = 200) -> str:
    """Run SQL on a connection (today every connection is SQL Server: T-SQL).

    - Reads (SELECT/WITH...): run inside a transaction that is always rolled back.
    - Writes (INSERT/UPDATE/DELETE/MERGE/DDL/EXEC...): the user must approve them in the broker window
      (this may take a while). They are committed only if approved and successful.
    Returns JSON with one or more result sets: {columns, rows, truncated} or {rowcount}.

    Args:
        sql: T-SQL batch (no GO).
        connection: connection name; omit for the default one (see list_connections).
        max_rows: maximum rows per result set (the broker enforces its own cap).
    """
    return _exec(sql, connection, max_rows)


@mcp.tool()
def list_databases(connection: str | None = None) -> str:
    """List the databases on the server."""
    return _exec("SELECT name, state_desc, recovery_model_desc FROM sys.databases ORDER BY name", connection, 1000)


@mcp.tool()
def list_tables(connection: str | None = None, schema: str | None = None) -> str:
    """List tables and views in the connection's current database, optionally filtered by schema."""
    sql = "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES"
    params: list = []
    if schema:
        sql += " WHERE TABLE_SCHEMA = ?"
        params.append(schema)
    return _exec(sql + " ORDER BY TABLE_SCHEMA, TABLE_NAME", connection, 5000, params)


@mcp.tool()
def describe_table(table: str, connection: str | None = None) -> str:
    """Columns of a table/view: type, length, nullability, default, and whether it is part of the PK.

    Args:
        table: 'schema.table' or 'table' (dbo schema by default).
    """
    schema, _, name = table.rpartition(".")
    schema = (schema or "dbo").strip("[]")
    name = name.strip("[]")
    sql = """
SELECT c.COLUMN_NAME, c.DATA_TYPE, c.CHARACTER_MAXIMUM_LENGTH, c.NUMERIC_PRECISION, c.NUMERIC_SCALE,
       c.IS_NULLABLE, c.COLUMN_DEFAULT,
       CASE WHEN pk.COLUMN_NAME IS NULL THEN 0 ELSE 1 END AS IS_PK
FROM INFORMATION_SCHEMA.COLUMNS c
LEFT JOIN (
    SELECT k.TABLE_SCHEMA, k.TABLE_NAME, k.COLUMN_NAME
    FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS t
    JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE k
      ON k.CONSTRAINT_NAME = t.CONSTRAINT_NAME AND k.TABLE_SCHEMA = t.TABLE_SCHEMA
    WHERE t.CONSTRAINT_TYPE = 'PRIMARY KEY'
) pk ON pk.TABLE_SCHEMA = c.TABLE_SCHEMA AND pk.TABLE_NAME = c.TABLE_NAME AND pk.COLUMN_NAME = c.COLUMN_NAME
WHERE c.TABLE_SCHEMA = ? AND c.TABLE_NAME = ?
ORDER BY c.ORDINAL_POSITION"""
    return _exec(sql, connection, 2000, [schema, name])


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
