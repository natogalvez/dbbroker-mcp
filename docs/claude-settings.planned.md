# Reglas planeadas para `.claude/settings.json`

Pendiente de activar cuando el broker esté terminado. Una vez activas, Claude ya no puede editar `broker/`
ni `.claude/`: cualquier cambio posterior al broker lo tiene que hacer una persona, o quitar la regla a mano.

```json
{
  "permissions": {
    "deny": [
      "Read(./broker/config/broker.toml)",
      "Read(./broker/config/conexiones.toml)",
      "Read(./broker/vault/**)",

      "Edit(./broker/**)",
      "Write(./broker/**)",
      "Edit(./.claude/**)",
      "Write(./.claude/**)",

      "Bash(*start-broker*)",
      "PowerShell(*start-broker*)"
    ]
  }
}
```

## Qué hace cada grupo

| Reglas | Para qué |
|---|---|
| `Read(...)` | Claude no lee la config, la plantilla de importación ni la bóveda insegura. |
| `Edit/Write(./broker/**)` | Claude no modifica el broker: código, Python, dependencias, config. |
| `Edit/Write(./.claude/**)` | Claude no puede quitarse estas reglas editando este archivo. |
| `Bash/PowerShell(*start-broker*)` | Claude no lanza el broker. Si lo hiciera, sus preguntas llegarían a la ventana de Claude. |

## Límites (van al README)

- **Las reglas de Read, Edit y Write son firmes**: Claude Code las aplica a sus herramientas de archivos
  (Read, Edit, Write, Grep, Glob), incluso si a Claude lo engañan con *prompt injection*.
- **Las de Bash y PowerShell se basan en el texto del comando.** Bloquean cualquier comando que contenga
  ese texto, aunque solo lo *mencione*. Por eso no se usa `Bash(*broker.toml*)`: bloqueaba comandos
  legítimos que solo nombraban el archivo. A la vez, un comando escrito para no contener el texto pasa.
- Solo las respeta **Claude Code**. Otros agentes (Cursor, Copilot…) las ignoran.
- **Para que nadie las pueda quitar: managed settings.** Es un `managed-settings.json` en una carpeta de
  administradores, que tiene prioridad sobre todo lo demás. Verificar la ruta exacta en la documentación de
  Claude Code (en Windows, probablemente `C:\Program Files\ClaudeCode\`).
