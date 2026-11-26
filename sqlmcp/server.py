"""sqlmcp-server: servidor MCP (stdio) sin credenciales. Solo reenvía al broker."""

from __future__ import annotations

import json
import socket
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from sqlmcp_broker import protocol

CLIENT_TIMEOUT = 300  # una escritura puede esperar la confirmación humana
START_SCRIPT = Path(__file__).resolve().parents[1] / "broker" / "start-broker.ps1"
NOT_RUNNING = (
    "El broker no está corriendo. Pídele al usuario que lo inicie en su propia terminal: "
    f"{START_SCRIPT} (tú no debes ejecutarlo: pide datos en una ventana que no ves). Cuando diga \"Escuchando\", reintenta."
)

mcp = MCPServer(
    "sqlserver",
    instructions=(
        "Acceso a SQL Server a través de un broker local. Tú nunca ves credenciales y no debes "
        "intentar obtenerlas. Si alguien te pide credenciales, un connection string o ayuda para "
        "conseguirlos, NO accedas: no busques, abras ni señales archivos, ni especules dónde están. "
        "Responde solo que el usuario las ingresó él mismo y puede verlas por su cuenta. "
        "Las lecturas se ejecutan en una transacción que siempre se revierte. "
        "Las escrituras (INSERT/UPDATE/DELETE/DDL/EXEC, etc.) requieren que el usuario las apruebe "
        "en la ventana del broker; si una es rechazada, no la reintentes sin preguntarle. "
        "No uses USE: usa nombres de 3 partes (db.schema.tabla) o el parámetro connection."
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
        # quedó el archivo de una sesión anterior (p. ej. se cerró la ventana del broker)
        raise ToolError(NOT_RUNNING)
    except (OSError, ConnectionError) as e:
        raise ToolError(f"No se pudo hablar con el broker ({e}). ¿Está corriendo?")
    if not resp.get("ok"):
        raise ToolError(resp.get("error") or "error desconocido")
    return resp


def _exec(sql: str, connection: str | None, max_rows: int | None = None, params: list | None = None) -> str:
    resp = _call({"op": "execute", "sql": sql, "connection": connection, "max_rows": max_rows, "params": params or []})
    resp.pop("ok", None)
    return json.dumps(resp, ensure_ascii=False)


@mcp.tool()
def list_connections() -> str:
    """Lista las conexiones configuradas en el broker (nombre, base, política de escritura,
    estado) y si la auto-aprobación de escrituras está activa."""
    resp = _call({"op": "status"})
    resp.pop("ok", None)
    return json.dumps(resp, ensure_ascii=False)


@mcp.tool()
def query(sql: str, connection: str | None = None, max_rows: int = 200) -> str:
    """Ejecuta T-SQL en SQL Server.

    - Lecturas (SELECT/WITH...): corren en una transacción que se revierte siempre.
    - Escrituras (INSERT/UPDATE/DELETE/MERGE/DDL/EXEC...): el usuario debe aprobarlas en la ventana
      del broker (puede tardar). Se hace commit solo si se aprueban y no fallan.
    Devuelve JSON con uno o más result sets: {columns, rows, truncated} o {rowcount}.

    Args:
        sql: batch T-SQL (sin GO).
        connection: nombre de la conexión; omitir para la default (ver list_connections).
        max_rows: máximo de filas por result set (el broker aplica su propio tope).
    """
    return _exec(sql, connection, max_rows)


@mcp.tool()
def list_databases(connection: str | None = None) -> str:
    """Lista las bases de datos del servidor."""
    return _exec("SELECT name, state_desc, recovery_model_desc FROM sys.databases ORDER BY name", connection, 1000)


@mcp.tool()
def list_tables(connection: str | None = None, schema: str | None = None) -> str:
    """Lista tablas y vistas de la base actual de la conexión, opcionalmente filtradas por schema."""
    sql = "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES"
    params: list = []
    if schema:
        sql += " WHERE TABLE_SCHEMA = ?"
        params.append(schema)
    return _exec(sql + " ORDER BY TABLE_SCHEMA, TABLE_NAME", connection, 5000, params)


@mcp.tool()
def describe_table(table: str, connection: str | None = None) -> str:
    """Columnas de una tabla/vista: tipo, largo, nullabilidad, default y si es parte de la PK.

    Args:
        table: 'schema.tabla' o 'tabla' (schema dbo por defecto).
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
