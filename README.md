# sqlmcp: MCP para SQL Server sin credenciales a la vista

```
[ventana admin]                               [tu ventana]
sqlmcp-broker ◄── 127.0.0.1 + HMAC ──► sqlmcp-server (MCP) ◄── stdio ──► Claude
 │ master password (oculta) → keepassxc-cli → user/clave
 │ conecta a SQL Server y descarta las credenciales
 └ aprueba escrituras en esta ventana
```

- **El broker** lo arrancas tú antes de abrir Claude. Es el único proceso que ve las credenciales.
- **El MCP** no tiene secretos: solo reenvía queries al broker.
- El protocolo no tiene ninguna operación que devuelva credenciales, cadenas de conexión ni config de KeePass.
  Usa JSON (nunca pickle), así un cliente no puede ejecutar código dentro del broker.
- **Lecturas:** corren dentro de una transacción que **siempre** se revierte.
- **Escrituras:** se aprueban en la ventana del broker. Una escritura es cualquier cosa con
  INSERT/UPDATE/DELETE/MERGE/DDL/EXEC/INTO/USE…, o que no empiece con SELECT/WITH/DECLARE/SET/PRINT/IF/BEGIN.

## Instalación

```powershell
cd C:\Projects\SQLMCP-own
uv sync
copy broker.example.toml broker.toml        # broker.toml está en .gitignore
notepad broker.toml                         # ruta del .kdbx, nombre de la entrada, servidor
claude mcp add --scope user sqlserver -- uv run --directory C:\Projects\SQLMCP-own sqlmcp-server
```

Cada entrada de KeePassXC usa sus campos estándar **UserName** y **Password**.

## Uso diario

```powershell
.\start-broker.ps1 -Elevate     # abre el broker en una ventana admin y pide la master password
claude                          # en tu ventana de siempre
```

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

Además, cada conexión tiene su `write_policy`:

- `confirm` (default): pregunta cada escritura.
- `trust`: aprueba siempre, útil para una base local de pruebas.
- `deny`: solo lectura, y la tecla `t` no lo cambia.

## Modelo de amenazas (léelo)

| Riesgo | Mitigación |
|---|---|
| Claude lee variables de entorno o archivos de config | No hay secretos en ninguno. La config solo trae nombres. |
| Claude lee la memoria del broker | El broker corre **elevado**: un proceso no elevado no puede abrir su memoria. |
| Master password visible en la lista de procesos | Se pasa a `keepassxc-cli` por stdin, nunca como argumento. |
| Errores del driver con datos del servidor | Los errores de login solo se muestran en la ventana del broker. Los errores de query van sin prefijos del driver. |
| Claude habla directo con el broker | Puede hacerlo, con la clave de `%LOCALAPPDATA%\sqlmcp\broker.json`. Eso le da el mismo poder que el MCP y las mismas reglas de aprobación. |

**Lo que la elevación NO cubre:** que el broker ejecute código que Claude pueda modificar.
Hoy hay tres cosas así:

1. **keepassxc-cli**: ✅ **cubierto por el broker** (ver la sección siguiente). Antes de pedir la master
   password, el broker exige una firma válida de KeePassXC en el exe **y** que nadie que no sea administrador
   pueda modificar la carpeta, sus DLLs (casi ninguna está firmada) ni las carpetas de arriba. Si algo falla,
   no pide la clave.
2. **Python** está en `%LOCALAPPDATA%`, que es escribible por tu usuario.
3. **Este proyecto** (`C:\Projects\SQLMCP-own`) también es escribible.

Para cerrar ese hueco, todo lo que ejecuta el broker tiene que vivir en una carpeta donde solo
escriben los administradores (p. ej. `C:\Program Files\...`). Ver "Endurecimiento" (pendiente).

## Proteger keepassxc-cli

Una versión portable en una carpeta de tu usuario (p. ej. `C:\AppsMisc\KeePassXC`) **no pasa** la
verificación, y no conviene cerrarle los permisos porque la app portable necesita escribir su config.
La solución es tener una copia del cli que use solo el broker, en una carpeta de administradores.
En una PowerShell **como administrador**:

```powershell
robocopy C:\AppsMisc\KeePassXC "C:\Program Files\sqlmcp-keepassxc" /E
```

Luego, en `broker.toml`:

```toml
cli = 'C:\Program Files\sqlmcp-keepassxc\keepassxc-cli.exe'
```

La copia hereda los permisos de `Program Files`, donde solo escriben los administradores. Si temes que la
carpeta original ya esté alterada, en vez de copiarla descomprime ahí el ZIP oficial de keepassxc.org.
Cuando actualices KeePassXC, repite la copia.

Para probar sin esto: `start-broker.ps1 -InsecureKeepass`. Esa opción no verifica nada.

## Notas

En Python los strings no se pueden sobrescribir en memoria. "Descartar las credenciales" significa
soltar las referencias, no borrar los bytes.
