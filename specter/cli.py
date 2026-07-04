import click
import os
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table
from rich.prompt import Confirm
from rich import print as rprint

from .scanner import scan_directory
from .analyzer import analyze_file, get_score_badge
from .reporter import generate_markdown_report, generate_html_report
from .watcher import start_watch
from .cve_scanner import scan_dependencies
from .diff_scanner import compare_branches
from .badge_server import start_badge_server, update_score, generate_badge_svg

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
@click.option("--output", "-o", default="specter_report.md", help="Output file (.md or .html)")
@click.option("--html", is_flag=True, default=False, help="Also generate an HTML report")
@click.option("--fix", is_flag=True, default=False, help="Interactive Fix Mode — AI will suggest patches")
@click.option("--cve", is_flag=True, default=False, help="Also scan dependencies for known CVEs")
@click.option("--badge", is_flag=True, default=False, help="Generate a security score badge SVG")
def scan(path, model, ollama_url, output, html, fix, cve, badge):
    """🔍 Scan a directory or file for security vulnerabilities."""
    console.print(BANNER)
    console.print(Panel(
        f"[bold cyan]Target:[/] {path}  |  [bold cyan]Model:[/] {model}  |  [bold cyan]Output:[/] {output}",
        title="⚙️ Scan Configuration"
    ))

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

    # CVE dependency scan
    cve_issues = []
    if cve:
        console.print("[cyan]🔎 Scanning dependencies for CVEs...[/]")
        cve_issues = scan_dependencies(path)
        if cve_issues:
            cve_table = Table(title="📦 Dependency CVEs Found", show_header=True, header_style="bold red")
            cve_table.add_column("Package")
            cve_table.add_column("Installed")
            cve_table.add_column("Fix Version")
            cve_table.add_column("CVE")
            cve_table.add_column("Severity")
            for c in cve_issues:
                color = {"CRITICAL": "red", "HIGH": "orange1", "MEDIUM": "yellow"}.get(c["severity"], "white")
                cve_table.add_row(c["package"], c["installed"], c["fix_version"], c["cve"], f"[{color}]{c['severity']}[/]")
            console.print(cve_table)
        else:
            console.print("[bold green]✅ No CVEs found in dependencies![/]\n")

    # Analyze source files
    results = []
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn(), TextColumn("{task.percentage:>3.0f}%"), console=console) as progress:
        task = progress.add_task("[cyan]Analyzing...", total=len(files))
        for file_info in files:
            progress.update(task, description=f"[cyan]Scanning [bold]{file_info['name']}[/]...")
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
    badge_icon = get_score_badge(overall_score)

    # Penalize for CVEs
    if cve_issues:
        for c in cve_issues:
            if c["severity"] == "CRITICAL":
                overall_score = max(0, overall_score - 15)
            elif c["severity"] == "HIGH":
                overall_score = max(0, overall_score - 8)

    # Print summary table
    table = Table(title="📊 Scan Results Summary", show_header=True, header_style="bold cyan")
    table.add_column("File", style="white")
    table.add_column("Score", justify="center")
    table.add_column("Issues", justify="center")
    table.add_column("Critical", justify="center", style="red")
    for result in results:
        b = get_score_badge(result["score"])
        critical = sum(1 for i in result["issues"] if i.get("severity") == "CRITICAL")
        table.add_row(result["filename"], f"{b} {result['score']}/100", str(len(result["issues"])), str(critical) if critical > 0 else "—")
    console.print(f"\n")
    console.print(table)
    console.print(f"\n[bold]Overall Security Score:[/] {badge_icon} [bold]{overall_score}/100[/]\n")

    # ✨ INTERACTIVE FIX MODE
    if fix:
        _run_interactive_fix(results, model, ollama_url)

    # Generate badge SVG
    if badge:
        svg_path = "specter_badge.svg"
        with open(svg_path, "w") as f:
            f.write(generate_badge_svg(overall_score))
        console.print(f"[bold green]✓[/] Badge saved to [bold]{svg_path}[/]")
        console.print(f"  Add to README: `![Security Score](specter_badge.svg)`")

    # Generate reports
    template_dir = str(Path(__file__).parent.parent / "templates")
    md_report = generate_markdown_report(results, overall_score, path)
    md_path = output if output.endswith(".md") else output.replace(".html", ".md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_report)
    console.print(f"[bold green]✓[/] Markdown report → [bold]{md_path}[/]")

    if html or output.endswith(".html"):
        try:
            html_content = generate_html_report(results, overall_score, path, template_dir)
            html_path = output if output.endswith(".html") else output.replace(".md", ".html")
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            console.print(f"[bold green]✓[/] HTML report → [bold]{html_path}[/]")
        except Exception as e:
            console.print(f"[yellow]⚠️  HTML skipped: {e}[/]")

    console.print(f"\n[bold green]✅ Scan complete![/] Stay secure. — DarkAIs 🖤\n")


def _run_interactive_fix(results, model, ollama_url):
    """Interactive mode: show each issue and offer AI-generated patch."""
    from langchain_community.llms import Ollama

    llm = Ollama(model=model, base_url=ollama_url, temperature=0)
    console.print("\n[bold magenta]🔧 INTERACTIVE FIX MODE[/bold magenta]")
    console.print("[dim]Review each issue and apply AI-generated patches interactively.[/dim]\n")

    for result in results:
        for issue in result["issues"]:
            if issue.get("severity") not in ("CRITICAL", "HIGH"):
                continue

            console.print(Panel(
                f"[bold]{issue.get('category')}[/] in [cyan]{result['filename']}[/]\n"
                f"Line: {issue.get('line', 'N/A')}\n"
                f"Issue: {issue.get('description')}\n"
                f"Severity: [red]{issue.get('severity')}[/]",
                title="🔍 Issue Found",
                border_style="red"
            ))

            if Confirm.ask("🤖 Ask AI to generate a fix?"):
                with console.status("[bold green]AI is generating a fix..."):
                    prompt = f"""You are a security expert. 
The following vulnerability was found in {result['filename']} at line {issue.get('line', 'N/A')}: 
Category: {issue.get('category')}
Description: {issue.get('description')}

Write ONLY the corrected code snippet that fixes this vulnerability. 
Include a brief comment explaining what changed. Keep it concise."""
                    fix_suggestion = llm.invoke(prompt)

                console.print(Panel(fix_suggestion, title="💡 AI Suggested Fix", border_style="green"))
            console.print()


@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--model", "-m", default="llama3")
@click.option("--ollama-url", default="http://localhost:11434")
def watch(path, model, ollama_url):
    """👁️ Watch a directory and scan files in real-time as they change."""
    console.print(BANNER)
    start_watch(path=path, model=model, ollama_url=ollama_url)


@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.argument("base", default="main")
@click.argument("target", default="HEAD")
@click.option("--model", "-m", default="llama3")
@click.option("--ollama-url", default="http://localhost:11434")
def compare(path, base, target, model, ollama_url):
    """🔀 Compare security issues between two git branches or commits."""
    console.print(BANNER)
    console.print(Panel(f"[bold cyan]Comparing:[/] {base} → {target}  |  [bold cyan]Model:[/] {model}", title="🔀 Security Diff"))

    with console.status(f"[bold green]Comparing {base} vs {target}..."):
        result = compare_branches(path, base, target, model, ollama_url)

    if not result["changed_files"]:
        console.print("[yellow]⚠️  No changed files found between these refs.[/]")
        return

    console.print(f"\n[dim]Files changed:[/] {', '.join(result['changed_files'])}\n")

    if result["added"]:
        console.print(f"[bold red]🔴 {len(result['added'])} NEW issue(s) introduced in `{target}`:[/]")
        for issue in result["added"]:
            console.print(f"  [red]●[/] [{issue.get('severity')}] {issue.get('category')} in {issue['file']} — {issue.get('description')}")
    else:
        console.print("[bold green]✅ No new security issues introduced![/]")

    if result["fixed"]:
        console.print(f"\n[bold green]🟢 {len(result['fixed'])} issue(s) FIXED in `{target}`:[/]")
        for issue in result["fixed"]:
            console.print(f"  [green]●[/] [{issue.get('severity')}] {issue.get('category')} in {issue['file']}")

    console.print()


@cli.command()
@click.argument("path", default=".", type=click.Path(exists=True))
def cve(path):
    """📦 Scan dependencies for known CVEs (offline database)."""
    console.print(BANNER)
    console.print(f"[cyan]🔎 Scanning dependencies in [bold]{path}[/]...\n")
    issues = scan_dependencies(path)
    if not issues:
        console.print("[bold green]✅ No known CVEs found in your dependencies![/]")
        return
    table = Table(title=f"📦 {len(issues)} CVE(s) Found", show_header=True, header_style="bold red")
    table.add_column("File")
    table.add_column("Package")
    table.add_column("Installed")
    table.add_column("Fix Version")
    table.add_column("CVE")
    table.add_column("Severity")
    table.add_column("Description")
    for c in issues:
        color = {"CRITICAL": "red", "HIGH": "orange1", "MEDIUM": "yellow"}.get(c["severity"], "white")
        table.add_row(
            Path(c["file"]).name, c["package"], c["installed"],
            f"[green]{c['fix_version']}[/]", c["cve"],
            f"[{color}]{c['severity']}[/]", c["description"]
        )
    console.print(table)
    console.print(f"\n[bold yellow]Run `pip install --upgrade <package>` to fix Python vulnerabilities.[/]\n")
