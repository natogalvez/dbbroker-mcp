"""Broker entry point. It runs with `python -I` (isolated): Python adds neither the script's folder nor
the current one to sys.path, so we explicitly add ONLY this folder."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sqlmcp_broker.broker import main  # noqa: E402

main()
