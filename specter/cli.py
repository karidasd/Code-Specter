import click
import os
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table
from rich import print as rprint

from .scanner import scan_directory
from .analyzer import analyze_file, get_score_badge
from .reporter import generate_markdown_report, generate_html_report

console = Console()

BANNER = """
[bold green]
  ██████╗ ██████╗ ██████╗ ███████╗      ███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗ 
 ██╔════╝██╔═══██╗██╔══██╗██╔════╝      ██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
 ██║     ██║   ██║██║  ██║█████╗  █████╗███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝
 ██║     ██║   ██║██║  ██║██╔══╝  ╚════╝╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗
 ╚██████╗╚██████╔╝██████╔╝███████╗      ███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║
  ╚═════╝ ╚═════╝ ╚═════╝ ╚══════╝      ╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
[/bold green]
[dim]  👁️  AI-Powered Static Code Security Analysis  |  100% Local  |  Zero Data Leaks  |  DarkAIs[/dim]
"""


@click.group()
def cli():
    """👁️ Code-Specter — AI-Powered Security Analysis for your codebase."""
    pass


@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--model", "-m", default="llama3", help="Ollama model to use (default: llama3)")
@click.option("--ollama-url", default="http://localhost:11434", help="Ollama server URL")
@click.option("--output", "-o", default="specter_report.md", help="Output file (supports .md and .html)")
@click.option("--html", is_flag=True, default=False, help="Also generate an HTML report")
def scan(path, model, ollama_url, output, html):
    """🔍 Scan a directory or file for security vulnerabilities."""
    console.print(BANNER)
    console.print(Panel(f"[bold cyan]Target:[/] {path}  |  [bold cyan]Model:[/] {model}  |  [bold cyan]Output:[/] {output}", title="⚙️ Scan Configuration"))

    # Discover files
    with console.status("[bold green]Discovering files..."):
        try:
            files = scan_directory(path)
        except FileNotFoundError as e:
            console.print(f"[bold red]Error:[/] {e}")
            return

    if not files:
        console.print("[yellow]⚠️  No supported source files found.[/yellow]")
        return

    console.print(f"\n[bold green]✓[/] Found [bold]{len(files)}[/] files to analyze.\n")

    # Analyze files
    results = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Analyzing...", total=len(files))
        for file_info in files:
            progress.update(task, description=f"[cyan]Analyzing [bold]{file_info['name']}[/]...")
            result = analyze_file(
                filepath=file_info["path"],
                filename=file_info.get("relative", file_info["name"]),
                model=model,
                ollama_url=ollama_url,
            )
            results.append(result)
            progress.advance(task)

    # Calculate overall score
    scores = [r["score"] for r in results]
    overall_score = int(sum(scores) / len(scores)) if scores else 100
    badge = get_score_badge(overall_score)

    # Print summary table
    console.print(f"\n")
    table = Table(title="📊 Scan Results Summary", show_header=True, header_style="bold cyan")
    table.add_column("File", style="white")
    table.add_column("Score", justify="center")
    table.add_column("Issues", justify="center")
    table.add_column("Critical", justify="center", style="red")

    for result in results:
        b = get_score_badge(result["score"])
        critical = sum(1 for i in result["issues"] if i.get("severity") == "CRITICAL")
        table.add_row(
            result["filename"],
            f"{b} {result['score']}/100",
            str(len(result["issues"])),
            str(critical) if critical > 0 else "—",
        )

    console.print(table)
    console.print(f"\n[bold]Overall Security Score:[/] {badge} [bold]{overall_score}/100[/]\n")

    # Generate reports
    template_dir = str(Path(__file__).parent.parent / "templates")
    md_report = generate_markdown_report(results, overall_score, path)

    # Save Markdown
    md_path = output if output.endswith(".md") else output.replace(".html", ".md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_report)
    console.print(f"[bold green]✓[/] Markdown report saved to [bold]{md_path}[/]")

    # Save HTML
    if html or output.endswith(".html"):
        try:
            html_content = generate_html_report(results, overall_score, path, template_dir)
            html_path = output if output.endswith(".html") else output.replace(".md", ".html")
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            console.print(f"[bold green]✓[/] HTML report saved to [bold]{html_path}[/]")
        except Exception as e:
            console.print(f"[yellow]⚠️  HTML generation skipped: {e}[/]")

    console.print(f"\n[bold green]✅ Scan complete![/] Stay secure. — DarkAIs 🖤\n")
