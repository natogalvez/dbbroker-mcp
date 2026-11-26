# sqlmcp: MCP para SQL Server sin credenciales a la vista

```
[ventana del broker: elevada, -NoProfile]       [tu ventana]
sqlmcp-broker ◄──── 127.0.0.1 + HMAC ────► sqlmcp-server (MCP) ◄── stdio ──► Claude
 │ master password (oculta) → .kdbx → usuario/clave de SQL
 │ conecta a SQL Server y descarta las credenciales
 └ aprueba escrituras en esta ventana
```

- **El broker** lo abres **tú** antes de abrir Claude, y es el único proceso que ve las credenciales.
  Te pide la master password de KeePass, lee usuario y clave del `.kdbx`, se conecta y se queda conectado.
- **El MCP** no tiene secretos: solo le reenvía queries al broker.
- **El broker nunca revela las credenciales.** El protocolo no tiene ninguna operación que las devuelva,
  ni la cadena de conexión ni la config de KeePass. Los errores de login solo salen en su ventana.
- **Lecturas:** corren dentro de una transacción que **siempre** se revierte.
- **Escrituras:** se aprueban en la ventana del broker.

## Estructura

```
SQLMCP-own/
├─ sqlmcp/server.py            el MCP (lo que usa Claude)
└─ broker/                     TODO lo del broker vive aquí adentro
   ├─ sqlmcp_broker/           código
   ├─ config/
   │   ├─ broker.example.toml
   │   └─ broker.toml          tu config (en .gitignore; sin secretos)
   ├─ start-broker.ps1         lo abres tú
   ├─ install-protected.ps1    modo protegido (opcional)
   ├─ .python/  .venv/  .uv-cache/   se crean solos la primera vez (en .gitignore)
   └─ pyproject.toml, uv.lock  dependencias del broker (pykeepass, pyodbc), con hashes
```

## Instalación

Necesitas [uv](https://docs.astral.sh/uv/) y el **ODBC Driver 18 for SQL Server**.

1. **Config:**
   ```powershell
   cd C:\Projects\SQLMCP-own\broker\config
   copy broker.example.toml broker.toml
   notepad broker.toml        # ruta del .kdbx, servidor, base, nombre de la entrada
   ```
   Cada entrada del `.kdbx` usa sus campos estándar **UserName** y **Password**. En `keepass_entry` va
   la ruta completa dentro del `.kdbx`: `Grupo/Subgrupo/Entrada`.

2. **Registrar el MCP en Claude:**
   ```powershell
   claude mcp add --scope user sqlserver -- uv run --directory C:\Projects\SQLMCP-own sqlmcp-server
   ```

## Uso diario

```powershell
C:\Projects\SQLMCP-own\broker\start-broker.ps1     # pide UAC y abre la ventana del broker
claude                                             # en tu ventana de siempre, cuando diga "Escuchando"
```

La primera vez, `start-broker.ps1` descarga Python y las dependencias **dentro de `broker\`**, verificadas
con los hashes de `uv.lock`. Después solo comprueba que estén al día. **Claude no debe ejecutar este
script**: la master password se escribe en la ventana del broker, nunca en la de Claude.

### Teclas en la ventana del broker

| Tecla | Acción |
|---|---|
| `t` | **Auto-aprobar escrituras** durante 30 min |
| `c` | Auto-aprobar escrituras toda la sesión |
| `r` | Revocar la auto-aprobación |
| `k` | Reconectar perfiles caídos (vuelve a pedir la master password) |
| `l` | Estado de las conexiones |
| `q` | Salir |

Cuando llega una escritura, el broker la muestra completa y pregunta
`[s] Sí  [n] No  [t] Sí + 30 min  [c] Sí + toda la sesión`. Si no respondes en `confirm_timeout`, se rechaza.
La auto-aprobación **solo** se activa desde el teclado del broker. Por diseño, Claude no puede activarla.

Cada conexión tiene su `write_policy`:
- `confirm` (default): pregunta cada escritura.
- `trust`: aprueba siempre, útil para una base local de pruebas.
- `deny`: solo lectura, y la tecla `t` no lo cambia.

## Modo normal y modo protegido

Claude corre con **tu mismo usuario de Windows**, así que puede modificar lo mismo que tú puedes modificar
sin elevar, y eso incluye este repo.

| | **Modo normal** (default) | **Modo protegido** (opcional) |
|---|---|---|
| Dónde corre el broker | `broker\` dentro del repo | `C:\Program Files\sqlmcp-broker` |
| Instalación | ninguna, `start-broker.ps1` y listo | `install-protected.ps1` como admin |
| El broker nunca revela las credenciales | ✅ | ✅ |
| Las credenciales no quedan en archivos, variables ni la config de Claude | ✅ | ✅ |
| Nadie sin elevar puede **modificar** el broker para que sí las revele | ❌ | ✅ |

Al arrancar, el broker verifica en qué modo está y lo dice en pantalla.

### Por qué el modo protegido necesita Program Files

Proteger una carpeta no basta: también hay que proteger **todas las carpetas de arriba**. Si tú eres
dueño de la carpeta padre, como pasa con `C:\Users\tu`, `C:\Projects` o el repo, Windows te deja renombrar
o borrar lo que tenga adentro, sin importar sus permisos. Un programa con tu usuario podría reemplazar el
broker justo después de que se verificó. `Program Files` es la única ubicación que viene protegida de
arriba abajo por defecto.

### Activar el modo protegido

```powershell
# PowerShell COMO ADMINISTRADOR
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Projects\SQLMCP-own\broker\install-protected.ps1
```

**Qué instala.** Todo va dentro de `C:\Program Files\sqlmcp-broker`:
- la carpeta `broker\` del **último commit** (`git archive`), no de los archivos sueltos;
- `config\broker.toml`, que te muestra antes de copiarlo, porque la config decide a qué servidor se
  mandan las credenciales;
- `bin\uv.exe`, una copia de tu uv;
- `.python\` y `.venv\`, verificados con los hashes de `uv.lock`;
- un acceso directo **sqlmcp broker** en el menú Inicio.

**Qué no hace:** no crea servicios, tareas programadas ni arranque automático, y no toca el registro ni
el PATH. El broker solo existe mientras tienes su ventana abierta y solo escucha en `127.0.0.1`.

**Actualizar o cambiar la config:** usa la copia **instalada** del instalador, porque la del repo es
editable sin elevar. Te muestra los commits nuevos de `broker\` para que los revises.
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp-broker\install-protected.ps1"              # código
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp-broker\install-protected.ps1" -ConfigOnly  # solo config
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp-broker\install-protected.ps1" -Uninstall   # desinstalar
```

**Confianza inicial:** la **primera** instalación usa el instalador del repo y tu `uv.exe`, y los dos
son editables sin elevar. Revísalos antes de esa primera vez.

Con `require_protected = true` en la config, el broker se niega a pedir la master password fuera del modo
protegido.

## Protecciones aplicadas en los dos modos

| Riesgo | Mitigación |
|---|---|
| Claude lee la memoria del broker | El broker corre **elevado**: un proceso sin elevar no puede abrir su memoria. |
| Tu perfil de PowerShell corre junto a la master password | `start-broker.ps1` abre la ventana con `-NoProfile`. |
| Variables de entorno de usuario (`PYTHONPATH`, `COMSPEC`, `UV_*`…) | Python corre con `-I` (aislado), el broker no usa `os.system` y el script limpia `UV_*`/`PYTHON*`. |
| Paquetes alterados | `uv sync --frozen --no-build` instala solo lo de `uv.lock`, con sus hashes y sin compilar nada. |
| Master password visible en la lista de procesos | Con `pykeepass` no sale del proceso. Con `backend = "cli"` va por stdin. |
| Claude habla directo con el broker | Puede, con la clave de `%LOCALAPPDATA%\sqlmcp\broker.json`. Tiene el mismo poder que el MCP y las mismas reglas de aprobación. |

**No cubierto:** procesos que ya son administradores y keyloggers. En Python los strings no se pueden
sobrescribir en memoria: "descartar las credenciales" significa soltar las referencias.

### backend = "cli" (opcional)

Para usar `keepassxc-cli` en vez de `pykeepass`, el broker exige la firma de KeePassXC en el exe y que su
carpeta solo sea modificable por administradores, porque sus DLLs no están firmadas. Una versión portable
en tu perfil no pasa la verificación:
```powershell
robocopy C:\ruta\a\KeePassXC "C:\Program Files\sqlmcp-keepassxc" /E     # como administrador
```

## Desarrollo

```powershell
uv run pytest        # no necesita SQL Server; los tests de KeePass usan keepassxc-cli si está
```
