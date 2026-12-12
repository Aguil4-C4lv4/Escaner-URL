"""Regenera index.html (visor con el reporte de ejemplo incrustado).

Uso: python tools/build_index.py
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from shadowprobe.report import render_viewer  # noqa: E402

sample = json.loads((ROOT / "examples" / "sample-report.json").read_text(encoding="utf-8"))
(ROOT / "index.html").write_text(render_viewer(sample=sample), encoding="utf-8")
print("index.html regenerado")
