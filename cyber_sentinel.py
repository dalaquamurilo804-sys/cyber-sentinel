"""Ponto de entrada: python cyber_sentinel.py analisar ... | verificar ..."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sentinel.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
