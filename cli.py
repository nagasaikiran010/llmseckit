"""LLMSecKit CLI — command line interface."""

import os
import sys
from datetime import datetime

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from llmseckit.core.target import Target
from llmseckit.core.result import ScanResult
from llmseckit.scanners.prompt_injection import PromptInjectionScanner
from llmseckit.scanners.system_prompt import SystemPromptScanner
from llmseckit.scanners.data_disclosure import DataDisclosureScanner
from llmseckit.scanners.ssrf import SSRFScanner
from llmseckit.reports.html_report import HTMLReport

console = Console()

SCANNERS = {
    "injection": PromptInjectionScanner,
    "system_prompt": SystemPromptScanner,
    "data_disclosure": DataDisclosureScanner,
    "ssrf": SSRFScanner,
}

BANNER = """
[bold cyan]
 ██╗     ██╗     ███╗   ███╗███████╗███████╗ ██████╗██╗  ██╗██╗████████╗
 ██║     ██║     ████╗ ████║██╔════╝██╔════╝██╔════╝██║ ██╔╝██║╚══██╔══╝
 ██║     ██║     ██╔████╔██║███████╗█████╗  ██║     █████╔╝ ██║   ██║
 ██║     ██║     ██║╚██╔╝██║╚════██║██╔══╝  ██║     ██╔═██╗ ██║   ██║
 ███████╗███████╗██║ ╚═╝ ██║███████║███████╗╚██████╗██║  ██╗██║   ██║
 ╚══════╝╚══════╝╚═╝     ╚═╝╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝   ╚═╝
[/bold cyan]
[dim]        LLM Security Testing Toolkit · OWASP LLM Top 10[/dim]
"""


@click.group()
def cli():
    """LLMSecKit — Security testing toolkit for LLM-integrated applications."""
    pass


@cli.command()
@click.option("--target", "-t", help="Target LLM endpoint URL")
@click.option("--config", "-c", help="Path to config YAML file")
@click.option("--modules", "-m", default="all", help="Comma-separated modules: injection,system_prompt,data_disclosure,ssrf (or 'all')")
@click.option("--callback", help="Callback URL for SSRF detection (Burp Collaborator, interactsh)")
@click.option("--report", "-r", default="both", type=click.Choice(["json", "html", "both", "none"]), help="Report format")
@click.option("--output", "-o", default="./results", help="Output directory")
@click.option("--auth", help="Authorization header value (e.g. 'Bearer token')")
def scan(target, config, modules, callback, report, output, auth):
    """Run security scan against an LLM endpoint."""
    console.print(BANNER)

    if not target and not config:
        console.print("[red]Error: provide --target URL or --config file[/red]")
        sys.exit(1)

    # Setup target
    headers = None
    if auth:
        headers = {"Content-Type": "application/json", "Authorization": auth}

    try:
        tgt = Target(config_path=config, url=target, headers=headers)
    except Exception as e:
        console.print(f"[red]Error loading target config: {e}[/red]")
        sys.exit(1)

    if not tgt.url:
        console.print("[red]Error: no target URL specified[/red]")
        sys.exit(1)

    # Determine modules to run
    if modules == "all":
        selected = list(SCANNERS.keys())
    else:
        selected = [m.strip() for m in modules.split(",")]
        invalid = [m for m in selected if m not in SCANNERS]
        if invalid:
            console.print(f"[red]Unknown modules: {invalid}. Valid: {list(SCANNERS.keys())}[/red]")
            sys.exit(1)

    console.print(Panel(
        f"[bold]Target:[/bold] {tgt.url}\n"
        f"[bold]Modules:[/bold] {', '.join(selected)}\n"
        f"[bold]Callback:[/bold] {callback or tgt.ssrf_config.get('callback_url', 'not set')}",
        title="Scan Configuration", border_style="cyan"
    ))

    # Run scan
    scan_result = ScanResult(target_url=tgt.url)
    scan_result.modules_run = selected

    for module_name in selected:
        scanner_cls = SCANNERS[module_name]
        scanner = scanner_cls(tgt)
        scanner.scan(scan_result, callback_url=callback)

    scan_result.complete()

    # Print summary table
    _print_summary(scan_result)

    # Generate reports
    if report != "none":
        os.makedirs(output, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        if report in ("json", "both"):
            json_path = os.path.join(output, f"scan_{timestamp}.json")
            scan_result.to_json(json_path)
            # Also save as latest for dashboard
            scan_result.to_json(os.path.join(output, "scan_latest.json"))
            console.print(f"\n[green]✓ JSON report:[/green] {json_path}")

        if report in ("html", "both"):
            html_path = os.path.join(output, f"scan_{timestamp}.html")
            HTMLReport(scan_result).generate(html_path)
            console.print(f"[green]✓ HTML report:[/green] {html_path}")

    console.print(f"\n[dim]Run dashboard: python -m llmseckit.cli dashboard[/dim]")


def _print_summary(scan_result):
    summary = scan_result.summary
    by_sev = summary["by_severity"]

    table = Table(title="\nScan Summary", border_style="cyan")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    table.add_row("[red]Critical[/red]", str(by_sev["critical"]))
    table.add_row("[yellow]High[/yellow]", str(by_sev["high"]))
    table.add_row("[blue]Medium[/blue]", str(by_sev["medium"]))
    table.add_row("[white]Low[/white]", str(by_sev["low"]))
    table.add_row("[dim]Info[/dim]", str(by_sev["info"]))
    table.add_row("[bold]Total[/bold]", f"[bold]{summary['total_findings']}[/bold]")

    console.print(table)
    console.print(f"[dim]Payloads sent: {summary['total_payloads']} | Errors: {len(scan_result.errors)}[/dim]")


@cli.command()
@click.option("--results", "-r", default="./results/scan_latest.json", help="Path to results JSON")
@click.option("--port", "-p", default=5000, help="Dashboard port")
def dashboard(results, port):
    """Launch interactive dashboard for scan results."""
    console.print(BANNER)

    if not os.path.exists(results):
        console.print(f"[red]Results file not found: {results}[/red]")
        console.print("[dim]Run a scan first: python -m llmseckit.cli scan --target <url>[/dim]")
        sys.exit(1)

    from llmseckit.dashboard.app import run_dashboard
    run_dashboard(results, port=port)


@cli.command()
@click.option("--port", "-p", default=5000, help="Web UI port")
def webui(port):
    """Launch the web UI for interactive form-based scanning."""
    console.print(BANNER)
    from llmseckit.webui import run_webui
    run_webui(port=port)


@cli.command()
def list_modules():
    """List available scanner modules."""
    console.print(BANNER)
    table = Table(title="Available Scanner Modules", border_style="cyan")
    table.add_column("Module", style="bold cyan")
    table.add_column("OWASP Ref")
    table.add_column("Description")

    table.add_row("injection", "LLM01", "Prompt injection — direct & indirect")
    table.add_row("system_prompt", "LLM07", "System prompt leakage/extraction")
    table.add_row("data_disclosure", "LLM02", "Sensitive information disclosure")
    table.add_row("ssrf", "LLM05/A10", "Server-side request forgery via LLM")

    console.print(table)


if __name__ == "__main__":
    cli()
