from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from mcp_proxy.engine import DetectionEngine
from mcp_proxy.proxy import run_stdio_proxy
from mcp_proxy.telemetry import TelemetryLogger

app = typer.Typer(
    name="mcp-proxy",
    help="Real-time MCP Security Proxy & DLP for AI Agents with SOC/ECS telemetry.",
    no_args_is_help=True,
)
console = Console(stderr=True)

DEFAULT_RULES = Path("rules/default_rules.yaml")
DEFAULT_LOG = Path("logs/security_events.jsonl")


@app.command()
def rules(
    rules_path: Annotated[Path, typer.Option("--rules", "-r")] = DEFAULT_RULES,
) -> None:
    """Wyświetla tabelę aktywnych reguł Detection-as-Code."""
    engine = DetectionEngine.from_yaml(rules_path)
    table = Table(title=f"Active Detection Rules ({rules_path})")
    table.add_column("ID", style="bold cyan")
    table.add_column("Name", style="white")
    table.add_column("Category", style="magenta")
    table.add_column("Severity", style="yellow")
    table.add_column("Action", style="bold red")
    table.add_column("OWASP LLM", style="dim")

    for rule in engine.rules:
        table.add_row(
            rule.id,
            rule.name,
            rule.category.value,
            rule.severity.value,
            rule.action.value,
            rule.owasp_llm or "-",
        )
    console.print(table)


@app.command()
def scan(
    text: Annotated[str, typer.Argument(help="Tekst lub payload do szybkiego przeskanowania.")],
    rules_path: Annotated[Path, typer.Option("--rules", "-r")] = DEFAULT_RULES,
) -> None:
    """Szybki skan pojedynczego ciągu znaków (z deobfuskacją i entropią)."""
    engine = DetectionEngine.from_yaml(rules_path)
    events = engine.inspect_text(text, session_id="cli-scan", direction="manual")
    if not events:
        console.print("[green]CLEAN[/] — nie wykryto żadnych zagrożeń.")
        return
    for event in events:
        console.print(
            f"[bold red]{event.action.value}[/] | {event.rule_id} ({event.rule_name}) | "
            f"layer={event.metadata.get('layer')} | match=[dim]{event.redacted_match}[/]"
        )


@app.command()
def run(
    command: Annotated[
        list[str],
        typer.Argument(help="Polecenie uruchamiające docelowy serwer MCP (np. python3 server.py)."),
    ],
    rules_path: Annotated[Path, typer.Option("--rules", "-r")] = DEFAULT_RULES,
    log_path: Annotated[Path, typer.Option("--log", "-l")] = DEFAULT_LOG,
) -> None:
    """Uruchamia proxy STDIO pomiędzy klientem AI a serwerem MCP."""
    engine = DetectionEngine.from_yaml(rules_path)
    telemetry = TelemetryLogger(log_path)
    console.print(
        f"[bold green]MCP Security Proxy active[/] | rules={len(engine.rules)} | "
        f"log={log_path} | target={' '.join(command)}"
    )
    exit_code = asyncio.run(run_stdio_proxy(command, engine=engine, telemetry=telemetry))
    raise typer.Exit(code=exit_code)
