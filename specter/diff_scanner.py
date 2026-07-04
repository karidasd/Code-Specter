import json
import subprocess
import tempfile
import os
from pathlib import Path
from typing import List, Dict, Tuple
from rich.console import Console

console = Console()


def get_git_diff_files(path: str, base: str, target: str) -> List[str]:
    """Get list of changed files between two git refs."""
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", base, target],
            cwd=path, capture_output=True, text=True, timeout=15
        )
        if result.returncode == 0:
            return [f.strip() for f in result.stdout.strip().split("\n") if f.strip()]
    except Exception:
        pass
    return []


def get_file_at_ref(path: str, filepath: str, ref: str) -> str:
    """Get file content at a specific git ref."""
    try:
        result = subprocess.run(
            ["git", "show", f"{ref}:{filepath}"],
            cwd=path, capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            return result.stdout
    except Exception:
        pass
    return ""


def compare_branches(path: str, base: str, target: str, model: str, ollama_url: str) -> Dict:
    """
    Compare security issues between two git branches/commits.
    Returns new issues introduced in target vs base.
    """
    from .analyzer import analyze_file, get_score_badge
    from .rules import SUPPORTED_EXTENSIONS

    changed_files = get_git_diff_files(path, base, target)
    if not changed_files:
        return {"added": [], "fixed": [], "unchanged": [], "changed_files": []}

    results = {"added": [], "fixed": [], "unchanged": [], "changed_files": changed_files}

    for filepath in changed_files:
        ext = Path(filepath).suffix
        if ext not in SUPPORTED_EXTENSIONS:
            continue

        # Analyze base version
        base_content = get_file_at_ref(path, filepath, base)
        target_content = get_file_at_ref(path, filepath, target)

        if not base_content and not target_content:
            continue

        base_issues = []
        target_issues = []

        with tempfile.TemporaryDirectory() as tmpdir:
            if base_content:
                base_path = os.path.join(tmpdir, f"base_{Path(filepath).name}")
                with open(base_path, "w", encoding="utf-8") as f:
                    f.write(base_content)
                base_result = analyze_file(base_path, filepath, model, ollama_url)
                base_issues = base_result.get("issues", [])

            if target_content:
                target_path = os.path.join(tmpdir, f"target_{Path(filepath).name}")
                with open(target_path, "w", encoding="utf-8") as f:
                    f.write(target_content)
                target_result = analyze_file(target_path, filepath, model, ollama_url)
                target_issues = target_result.get("issues", [])

        # Simple diff: issues in target that weren't in base
        base_cats = {i.get("category") for i in base_issues}
        target_cats = {i.get("category") for i in target_issues}

        newly_added = [i for i in target_issues if i.get("category") not in base_cats]
        newly_fixed = [i for i in base_issues if i.get("category") not in target_cats]

        for issue in newly_added:
            results["added"].append({"file": filepath, **issue})
        for issue in newly_fixed:
            results["fixed"].append({"file": filepath, **issue})

    return results
