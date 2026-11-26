# sqlmcp: MCP para SQL Server sin credenciales a la vista

```
[ventana admin, -NoProfile]                   [tu ventana]
C:\Program Files\sqlmcp                       C:\Projects\SQLMCP-own
sqlmcp-broker ◄── 127.0.0.1 + HMAC ──► sqlmcp-server (MCP) ◄── stdio ──► Claude
 │ master password (oculta) → .kdbx (pykeepass) → usuario/clave
 │ conecta a SQL Server y descarta las credenciales
 └ aprueba escrituras en esta ventana
```

- **El broker** lo arrancas tú antes de abrir Claude. Es el único proceso que ve las credenciales.
  Corre **instalado** en `C:\Program Files\sqlmcp`, donde solo escriben los administradores.
- **El MCP** corre desde el repo y no tiene secretos: solo reenvía queries al broker.
- El protocolo no tiene ninguna operación que devuelva credenciales, cadenas de conexión ni config de KeePass.
  Usa JSON (nunca pickle), así un cliente no puede ejecutar código dentro del broker.
- **Lecturas:** corren dentro de una transacción que **siempre** se revierte.
- **Escrituras:** se aprueban en la ventana del broker.

## Instalación (una vez)

1. **Config.** En el repo:
   ```powershell
   cd C:\Projects\SQLMCP-own
   copy broker.example.toml broker.toml        # broker.toml está en .gitignore
   notepad broker.toml                         # ruta del .kdbx, servidor, base, nombre de la entrada
   ```
   Cada entrada del .kdbx usa sus campos estándar **UserName** y **Password**.
   `keepass_entry` es la ruta completa dentro del .kdbx: `Grupo/Subgrupo/Entrada`.

2. **Commit.** El instalador instala **el último commit**, no los archivos sueltos.

3. **Instalar el broker.** Abre una PowerShell **como administrador** y corre:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\Projects\SQLMCP-own\install-broker.ps1
   ```
   Te muestra la config y los commits, y te pide confirmar cada cosa. Instala Python, las dependencias
   (verificadas con los hashes de `uv.lock`), el broker, la config y un acceso directo en el menú Inicio.
   Al final verifica la instalación.

4. **Registrar el MCP en Claude:**
   ```powershell
   claude mcp add --scope user sqlserver -- uv run --directory C:\Projects\SQLMCP-own sqlmcp-server
   ```

## Uso diario

1. Menú Inicio → **sqlmcp broker**. También puedes correr
   `& "C:\Program Files\sqlmcp\start-broker.ps1"` desde tu PowerShell normal.
   Se abre una ventana elevada que verifica la instalación y te pide la master password.
2. Cuando diga `Escuchando…`, corre `claude` en tu ventana de siempre.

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

## Cambiar la config o actualizar

- **Solo la config:** edita `broker.toml` en el repo y corre la copia **instalada** del instalador con
  `-ConfigOnly`. Así no hace falta commit ni reinstalar Python.
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp\install-broker.ps1" -ConfigOnly
  ```
- **Código nuevo:** haz commit y corre el mismo comando sin `-ConfigOnly`. Te muestra los commits
  y archivos que cambiaron desde la instalación anterior. **Revísalos antes de confirmar**
  (`git diff <anterior> <nuevo>`).

Usa siempre el instalador de `Program Files`, no el del repo. El del repo lo puedo modificar yo.

## Modo desarrollo

`.\start-broker.ps1 -Elevate -Insecure` corre el broker desde el repo, sin instalar. **No es seguro**:
el código y Python son editables sin elevar. Sin `-Insecure` el broker se niega a pedir la master password,
aunque las conexiones con autenticación de Windows funcionan igual.

`uv run pytest` corre los tests. No necesitan SQL Server; los de KeePass usan `keepassxc-cli` si está.

## Modelo de amenazas

Claude corre con tu mismo usuario de Windows, sin elevar. Puede leer y escribir lo mismo que tú puedes sin elevar.

| Riesgo | Mitigación |
|---|---|
| Claude lee variables de entorno o archivos de config | No hay secretos en ninguno. La config solo trae nombres. |
| Claude lee la memoria del broker | El broker corre **elevado**: un proceso no elevado no puede abrir su memoria. |
| Claude modifica el código, Python o las librerías que manejan la master password | Todo eso vive en `Program Files`. Al arrancar, el broker verifica que nada sea modificable sin elevar y, si algo lo es, **no pide la master password**. |
| Claude edita la config (p. ej. `server` a un host suyo, otra `keepass_entry`, `write_policy = "trust"`) | La config instalada está en `Program Files`. El instalador te la muestra antes de copiarla. |
| Claude edita tu perfil de PowerShell para que corra en la ventana elevada | El lanzador y el instalador usan `-NoProfile`. |
| Variables de entorno de usuario (`PYTHONPATH`, `COMSPEC`, `UV_*`…) | Python corre con `-I` (aislado), el broker no usa `os.system` y el instalador limpia `UV_*`/`PYTHON*`. |
| Paquetes alterados en la caché de uv | El instalador usa `--no-cache`, `--require-hashes` y `--only-binary`. |
| Master password visible en la lista de procesos | Con `pykeepass` no sale del proceso. Con `backend = "cli"` va por stdin. |
| Claude habla directo con el broker | Puede, con la clave de `%LOCALAPPDATA%\sqlmcp\broker.json`. Tiene el mismo poder que el MCP y las mismas reglas de aprobación. |

**Confianza inicial (TOFU):** la **primera** instalación corre el `install-broker.ps1` del repo y el `uv.exe`
de tu perfil, que yo podría haber modificado. Revísalos antes de esa primera vez. Después, el instalador
y `uv` usados son las copias de `Program Files`.

**No cubierto:** un proceso que ya sea administrador, y keyloggers del sistema.
En Python los strings no se pueden sobrescribir en memoria: "descartar las credenciales" significa soltar
las referencias, no borrar los bytes.

### backend = "cli" (opcional)

Para usar `keepassxc-cli` en vez de `pykeepass`, el cli tiene que estar en una carpeta de administradores.
El broker exige la firma de KeePassXC en el exe y permisos de solo administrador en toda su carpeta,
porque las DLLs no están firmadas. Una versión portable en tu perfil no pasa la verificación. Cópiala así:

```powershell
robocopy C:\AppsMisc\KeePassXC "C:\Program Files\sqlmcp-keepassxc" /E     # como administrador
```
