import os
import json
import time
import threading
from pathlib import Path
from typing import Dict, Optional
from rich.console import Console
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from .scanner import scan_directory
from .analyzer import analyze_file, get_score_badge
from .rules import SUPPORTED_EXTENSIONS, SKIP_DIRS

console = Console()


class SecurityWatcher(FileSystemEventHandler):
    def __init__(self, model: str, ollama_url: str, cooldown: float = 2.0):
        self.model = model
        self.ollama_url = ollama_url
        self.cooldown = cooldown
        self._last_scan: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _should_scan(self, path: str) -> bool:
        ext = Path(path).suffix
        if ext not in SUPPORTED_EXTENSIONS:
            return False
        for skip in SKIP_DIRS:
            if skip in path:
                return False
        now = time.time()
        with self._lock:
            last = self._last_scan.get(path, 0)
            if now - last < self.cooldown:
                return False
            self._last_scan[path] = now
        return True

    def _scan_file(self, path: str):
        filename = Path(path).name
        console.print(f"\n[cyan]🔍 Change detected:[/] [bold]{filename}[/] — scanning...")
        result = analyze_file(
            filepath=path,
            filename=filename,
            model=self.model,
            ollama_url=self.ollama_url,
        )
        badge = get_score_badge(result["score"])
        if not result["issues"]:
            console.print(f"[bold green]✅ {filename}[/] — {badge} {result['score']}/100 — No issues found!")
        else:
            console.print(f"[bold yellow]⚠️  {filename}[/] — {badge} {result['score']}/100 — {len(result['issues'])} issue(s) found!")
            for issue in result["issues"]:
                sev = issue.get("severity", "INFO")
                color = {"CRITICAL": "red", "HIGH": "orange1", "MEDIUM": "yellow"}.get(sev, "white")
                line = f"Line {issue['line']}" if issue.get("line") else ""
                console.print(f"  [{color}]● [{sev}][/] {issue.get('category')} {line} — {issue.get('description')}")
                console.print(f"    [green]💡 {issue.get('recommendation')}[/]")

    def on_modified(self, event):
        if not event.is_directory and self._should_scan(event.src_path):
            thread = threading.Thread(target=self._scan_file, args=(event.src_path,))
            thread.daemon = True
            thread.start()

    def on_created(self, event):
        if not event.is_directory and self._should_scan(event.src_path):
            thread = threading.Thread(target=self._scan_file, args=(event.src_path,))
            thread.daemon = True
            thread.start()


def start_watch(path: str, model: str, ollama_url: str):
    handler = SecurityWatcher(model=model, ollama_url=ollama_url)
    observer = Observer()
    observer.schedule(handler, path=path, recursive=True)
    observer.start()
    console.print(f"\n[bold green]👁️  Code-Specter is watching[/] [bold cyan]{path}[/]")
    console.print("[dim]Press Ctrl+C to stop...[/]\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        console.print("\n[yellow]👁️  Specter stopped watching.[/]")
    observer.join()
