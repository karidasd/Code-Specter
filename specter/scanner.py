import os
from pathlib import Path
from typing import List, Dict
from .rules import SUPPORTED_EXTENSIONS, SKIP_DIRS


def scan_directory(path: str) -> List[Dict]:
    """Walk a directory and return all supported source files."""
    files = []
    root = Path(path)

    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {path}")

    if root.is_file():
        if root.suffix in SUPPORTED_EXTENSIONS:
            files.append({"path": str(root), "name": root.name, "ext": root.suffix})
        return files

    for dirpath, dirnames, filenames in os.walk(root):
        # Skip unwanted directories
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for filename in filenames:
            filepath = Path(dirpath) / filename
            if filepath.suffix in SUPPORTED_EXTENSIONS:
                files.append({
                    "path": str(filepath),
                    "name": filename,
                    "ext": filepath.suffix,
                    "relative": str(filepath.relative_to(root))
                })

    return files


def read_file_chunks(filepath: str, chunk_size: int = 150) -> List[Dict]:
    """Read a file and split into chunks of lines for analysis."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except Exception:
        return []

    chunks = []
    for i in range(0, len(lines), chunk_size):
        chunk_lines = lines[i:i + chunk_size]
        chunk_text = "".join(chunk_lines)
        if chunk_text.strip():
            chunks.append({
                "start_line": i + 1,
                "end_line": i + len(chunk_lines),
                "content": chunk_text,
            })
    return chunks


def quick_pattern_scan(filepath: str, patterns: List[str]) -> List[int]:
    """Fast regex-free scan for pattern keywords — returns matching line numbers."""
    hits = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for i, line in enumerate(f, 1):
                lower = line.lower()
                if any(p.lower() in lower for p in patterns):
                    hits.append(i)
    except Exception:
        pass
    return hits
