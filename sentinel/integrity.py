"""Hash SHA-256 dos arquivos de log (seção 4.3 do artigo).

O manifesto usa o mesmo formato do `sha256sum`, então também pode ser
conferido nas VMs Debian com `sha256sum -c hashes.sha256`.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

MANIFEST = "hashes.sha256"


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(files: list[str | Path], out_dir: str | Path) -> Path:
    """Grava o manifesto em out_dir. Os caminhos ficam relativos a out_dir."""
    out_dir = Path(out_dir)
    lines = []
    for f in files:
        f = Path(f)
        rel = Path(f).resolve().relative_to(out_dir.resolve()) if _inside(f, out_dir) else f.resolve()
        lines.append(f"{sha256_file(f)}  {rel.as_posix()}")
    manifest = out_dir / MANIFEST
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def verify_manifest(out_dir: str | Path) -> list[tuple[str, str]]:
    """Retorna [(arquivo, status)] com status 'OK', 'ALTERADO' ou 'AUSENTE'."""
    out_dir = Path(out_dir)
    results = []
    for line in (out_dir / MANIFEST).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, name = line.split("  ", 1)
        p = Path(name) if Path(name).is_absolute() else out_dir / name
        if not p.exists():
            results.append((name, "AUSENTE"))
        elif sha256_file(p) != expected:
            results.append((name, "ALTERADO"))
        else:
            results.append((name, "OK"))
    return results


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False
