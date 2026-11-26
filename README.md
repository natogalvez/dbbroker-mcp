# sqlmcp: MCP para SQL Server sin credenciales a la vista

```
[ventana del broker: elevada, -NoProfile]       [tu ventana]
sqlmcp-broker ◄──── 127.0.0.1 + HMAC ────► sqlmcp-server (MCP) ◄── stdio ──► Claude
 │ bóveda (.kdbx + key file) → servidor, usuario, clave
 │ conecta a SQL Server y descarta las credenciales
 └ aprueba escrituras en esta ventana
```

- **El broker** lo abres **tú** antes de abrir Claude, y es el único proceso que ve las credenciales.
  Abre la bóveda, se conecta y se queda conectado.
- **La bóveda** es un `.kdbx` (formato KeePass) que se abre con un **key file**, sin contraseña que
  escribir. Cada entrada es una conexión.
- **El MCP** no tiene secretos: solo le reenvía queries al broker.
- **El broker nunca revela las credenciales.** El protocolo no tiene ninguna operación que las devuelva,
  ni el servidor ni nada de la bóveda. Claude solo ve el nombre de cada conexión y su base de datos.
- **Lecturas:** corren dentro de una transacción que **siempre** se revierte.
- **Escrituras:** se aprueban en la ventana del broker.

## Estructura

```
SQLMCP-own/
├─ sqlmcp/server.py              el MCP (lo que usa Claude)
└─ broker/                       TODO lo del broker vive aquí adentro
   ├─ sqlmcp_broker/             código
   ├─ config/
   │   ├─ broker.example.toml    comportamiento (opcional): write_policy, max_rows…
   │   └─ conexiones.example.toml  plantilla para importar conexiones con -From
   ├─ start-broker.ps1           lo abres tú: arranca el broker o crea la bóveda
   ├─ install-protected.ps1      modo protegido (opcional)
   ├─ vault/                     bóveda INSEGURA, si la usas (en .gitignore)
   ├─ .python/ .venv/ .uv-cache/ se crean solos la primera vez (en .gitignore)
   └─ pyproject.toml, uv.lock    dependencias del broker (pykeepass, pyodbc), con hashes
```

## Instalación

Necesitas [uv](https://docs.astral.sh/uv/) y el **ODBC Driver 18 for SQL Server**.

### 1. Crear la bóveda

```powershell
C:\Projects\SQLMCP-own\broker\start-broker.ps1 -NewVault              # segura (default): pide UAC
C:\Projects\SQLMCP-own\broker\start-broker.ps1 -NewVault -Insecure    # insegura: sin elevar
```

Si te lo saltas no pasa nada: la primera vez que arranques el broker sin bóveda, te ofrece crearla ahí
mismo y después arranca.

Se abre una **ventana de edición del broker**, que funciona como un Notepad. Ahí puedes:
- **pegar un connection string** tal cual (ODBC o ADO.NET) y ponerle nombre (`dev`, `prod`…); o
- llenar una o más conexiones con la plantilla (servidor, puerto, base, usuario, clave…).

Presionas **Guardar** (o Ctrl+S) y listo. Lo que escribes **va de la ventana a la bóveda sin pasar por
el disco**: no hay archivo que borrar, y no queda en ninguna caché, como sí pasa con el Notepad de
Windows 11. La ventana corre elevada, así que un programa sin elevar no puede leer su contenido. Al
cerrarla, **el portapapeles se vacía**. Si tienes activado el historial del portapapeles (Win+V), el
broker te avisa para que lo borres a mano.

Para agregar más conexiones después, corre el mismo comando. Si prefieres no usar la ventana,
`-Console` pregunta los datos en la consola, con la clave oculta.

| | Segura (default) | `-Insecure` |
|---|---|---|
| Dónde | `C:\ProgramData\sqlmcp-vault\` | `broker\vault\` |
| Quién puede leer la bóveda y el key file | solo SYSTEM y Administradores | cualquier proceso de tu usuario |
| ¿Claude podría leerla? | **No** (corre sin elevar) | Sí, si se lo propone |
| El broker corre | elevado (UAC) | sin elevar: elevar no aporta si la bóveda ya es legible |

**Importar desde un archivo** (opcional): copia `broker\config\conexiones.example.toml`, llénalo y corre
```powershell
C:\Projects\SQLMCP-own\broker\start-broker.ps1 -NewVault -From C:\ruta\conexiones.toml
```
El broker lo importa y después **lo sobrescribe con ceros y lo borra**. Mientras el archivo existe,
cualquier proceso de tu usuario lo puede leer. Además, algunos editores, como el Notepad de Windows 11
o VS Code, guardan copias en su caché dentro de tu perfil. Por eso la ventana del broker es la forma
recomendada.

**Respaldo:** si pierdes el key file (`.keyx`), pierdes la bóveda, aunque basta con crearla de nuevo.
KeePassXC puede abrirla: *Abrir base de datos* → sin contraseña → key file.

### 2. Registrar el MCP en Claude

```powershell
claude mcp add --scope user sqlserver '--' uv run --directory C:\Projects\SQLMCP-own sqlmcp-server
```
En PowerShell el `--` va **entre comillas**. Sin ellas, PowerShell se lo come y `claude` cree que
`--directory` es una opción suya (`error: unknown option '--directory'`).

## Uso diario

```powershell
C:\Projects\SQLMCP-own\broker\start-broker.ps1     # abre la ventana del broker
claude                                             # en tu ventana de siempre, cuando diga "Escuchando"
```

- Sin opciones usa la bóveda segura si existe (pide UAC), y si no, la insegura (sin elevar).
  Para forzar una: `-Secure` o `-Insecure`.
- Por defecto conecta **todas** las conexiones de la bóveda. Para algunas: `-Connection dev` o
  `-Connection dev,prod`. Claude elige entre las conectadas por nombre.
- Varias bóvedas: `-NewVault -Vault clientes`, y después `start-broker.ps1 -Vault clientes`.
- **`start-broker.ps1 -ListVaults`** muestra qué bóvedas hay: nombre, segura o insegura, conexiones y si
  siguen existiendo. Lee el registro `broker\config\vaults.json`, que el broker actualiza al crear o
  modificar una bóveda (solo nombres, sin secretos), y lo compara con lo que hay en disco. **A propósito
  no muestra ni guarda rutas.** Las seguras solo se pueden verificar elevado, porque sin elevar no se
  puede ver dentro de su carpeta.

La primera vez, `start-broker.ps1` descarga Python y las dependencias **dentro de `broker\`**, verificadas
con los hashes de `uv.lock`. **Claude no debe ejecutar este script**: todo se escribe en la ventana del
broker, nunca en la de Claude.

### Teclas en la ventana del broker

| Tecla | Acción |
|---|---|
| `t` | **Auto-aprobar escrituras** durante 30 min |
| `c` | Auto-aprobar escrituras toda la sesión |
| `r` | Revocar la auto-aprobación |
| `k` | Reconectar las conexiones caídas (vuelve a leer la bóveda) |
| `l` | Estado de las conexiones |
| `q` | Salir |

Cuando llega una escritura, el broker la muestra completa y pregunta
`[s] Sí  [n] No  [t] Sí + 30 min  [c] Sí + toda la sesión`. Si no respondes en `confirm_timeout`, se rechaza.
La auto-aprobación **solo** se activa desde el teclado del broker. Por diseño, Claude no puede activarla.

### Config del broker (opcional)

`broker\config\broker.toml` (copia de `broker.example.toml`) ajusta el comportamiento, no las conexiones:
- `write_policy` por conexión: `confirm` (default), `trust` (aprueba siempre) o `deny` (solo lectura);
- `max_rows`, `query_timeout`, la conexión por defecto;
- una **bóveda propia**, como un grupo exportado con KeeShare desde tu KeePassXC, en vez de la que crea `-NewVault`.

## Modo normal y modo protegido

Hay dos cosas que proteger: **la bóveda** (dónde están las claves) y **el código del broker** (lo que las lee).

| | Código en el repo (normal) | Código en Program Files (protegido) |
|---|---|---|
| Instalación | ninguna | `install-protected.ps1` como admin |
| El broker nunca revela las credenciales | ✅ | ✅ |
| Nadie sin elevar puede **modificar** el broker para que sí las revele | ❌ | ✅ |

Con una bóveda **segura**, Claude no puede leer las claves directamente. Pero si el código está en modo
normal, un agente podría modificar el broker para que, al correr elevado, las copie a otro lado.
**Bóveda segura + código protegido** cierra las dos vías. Al arrancar, el broker dice en qué situación está.

### Por qué el modo protegido necesita Program Files

Proteger una carpeta no basta: también hay que proteger **todas las carpetas de arriba**. Si tú eres
dueño de la carpeta padre, como pasa con `C:\Users\tu`, `C:\Projects` o el repo, Windows te deja renombrar
o borrar lo que tenga adentro, sin importar sus permisos. Un programa con tu usuario podría reemplazar el
broker justo después de que se verificó. `Program Files` es la única ubicación que viene protegida de
arriba abajo por defecto. La bóveda segura no tiene este problema porque `C:\ProgramData` no es tuya.

### Activar el modo protegido

```powershell
# PowerShell COMO ADMINISTRADOR
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Projects\SQLMCP-own\broker\install-protected.ps1
```

**Qué instala.** Todo va dentro de `C:\Program Files\sqlmcp-broker`:
- la carpeta `broker\` del **último commit** (`git archive`), no de los archivos sueltos;
- la config, que te muestra antes de copiarla;
- `bin\uv.exe`, una copia de tu uv;
- `.python\` y `.venv\`, verificados con los hashes de `uv.lock`;
- un acceso directo **sqlmcp broker** en el menú Inicio.

**Qué no hace:** no crea servicios, tareas programadas ni arranque automático, y no toca el registro ni
el PATH. El broker solo existe mientras tienes su ventana abierta y solo escucha en `127.0.0.1`.

**Actualizar o desinstalar:** usa la copia **instalada** del instalador, porque la del repo es editable
sin elevar.
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp-broker\install-protected.ps1"              # código
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp-broker\install-protected.ps1" -ConfigOnly  # solo config
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp-broker\install-protected.ps1" -Uninstall   # desinstalar
```

**Confianza inicial:** la **primera** instalación usa el instalador del repo y tu `uv.exe`, y los dos
son editables sin elevar. Revísalos antes de esa primera vez.

## Protecciones aplicadas siempre

| Riesgo | Mitigación |
|---|---|
| Claude lee la memoria del broker | El broker corre **elevado**: un proceso sin elevar no puede abrir su memoria. |
| Tu perfil de PowerShell corre en la ventana elevada | `start-broker.ps1` abre la ventana con `-NoProfile`. |
| Variables de entorno de usuario (`PYTHONPATH`, `COMSPEC`, `PROGRAMDATA`, `UV_*`…) | Python corre con `-I`, el broker no usa `os.system`, las rutas del sistema salen de la API de Windows y el script limpia `UV_*`/`PYTHON*`. |
| Paquetes alterados | `uv sync --frozen --no-build` instala solo lo de `uv.lock`, con sus hashes y sin compilar nada. |
| La bóveda segura queda con permisos débiles | Al arrancar, el broker verifica que solo administradores puedan leerla; si no, no la abre. |
| Claude habla directo con el broker | Puede, con la clave de `%LOCALAPPDATA%\sqlmcp\broker.json`. Tiene el mismo poder que el MCP y las mismas reglas de aprobación. |

**No cubierto:** procesos que ya son administradores, como cualquier programa que apruebes con UAC, y
keyloggers. En Python los strings no se pueden sobrescribir en memoria: "descartar las credenciales"
significa soltar las referencias.

## Reglas para Claude Code (`.claude/settings.json`)

El repo trae reglas que Claude Code aplica cuando trabajas **dentro de este repo**:

| Reglas | Para qué |
|---|---|
| `Read(./broker/config/broker.toml)`, `conexiones.toml`, `broker/vault/**` | Claude no lee la config, la plantilla de importación ni la bóveda insegura. |
| `Edit/Write(./broker/**)` | Claude no modifica el broker: código, dependencias, config. |
| `Edit/Write(./.claude/**)` | Claude no puede quitarse estas reglas editando el archivo. |
| `Bash/PowerShell(*start-broker*)` | Claude no lanza el broker: sus preguntas llegarían a la ventana de Claude. |

Para cambiar el broker con ayuda de Claude, tienes que quitar las reglas a mano y volver a ponerlas después.

**Límites:**
- **Read, Edit y Write son firmes**: Claude Code las aplica a sus herramientas de archivos (Read, Edit,
  Write, Grep, Glob), aunque a Claude lo engañen con *prompt injection*.
- **Bash y PowerShell se basan en el texto del comando.** Bloquean cualquier comando que *mencione*
  `start-broker`, incluso uno legítimo, y un comando escrito para no contenerlo pasa. Por eso no hay reglas
  de Bash para `broker.toml`: estorbaban más de lo que protegían.
- Solo aplican **en este repo** y solo las respeta **Claude Code**. Otros agentes las ignoran. Lo que
  protege de verdad es la bóveda **segura**, que es del sistema operativo y no depende de ningún agente.
- **Para que nadie las pueda quitar**, cópialas a un `managed-settings.json` de administrador, que tiene
  prioridad sobre todo lo demás (en Windows, `C:\Program Files\ClaudeCode\`; confirma la ruta en la
  documentación de Claude Code).

## Desarrollo

```powershell
uv run pytest        # no necesita SQL Server; un test usa keepassxc-cli, si está, para comprobar la compatibilidad
```
