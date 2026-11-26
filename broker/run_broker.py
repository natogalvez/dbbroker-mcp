"""Punto de entrada del broker. Se corre con `python -I` (aislado): Python no agrega la carpeta del
script ni la actual a sys.path, así que agregamos explícitamente SOLO esta carpeta."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sqlmcp_broker.broker import main  # noqa: E402

main()
