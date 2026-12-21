from __future__ import annotations

from pathlib import Path

from rich.console import Console

from mcp_proxy.schemas import Action, SecurityEvent, Severity

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.LOW: "dim cyan",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "bold dark_orange",
    Severity.CRITICAL: "bold red",
}

_ACTION_STYLE: dict[Action, str] = {
    Action.ALLOW: "green",
    Action.ALERT: "yellow",
    Action.BLOCK: "bold white on red",
}


class TelemetryLogger:
    """Zapisuje zdarzenia SOC/ECS do pliku JSONL oraz wypisuje alerty na stderr."""

    def __init__(self, log_path: str | Path = "logs/security_events.jsonl") -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # Ważne: w MCP przez STDIO kanał stdout służy wyłącznie do JSON-RPC.
        # Wszystkie komunikaty dla człowieka kierujemy na stderr.
        self._console = Console(stderr=True)

    def emit(self, event: SecurityEvent) -> None:
        line = event.model_dump_json(by_alias=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

        sev_style = _SEVERITY_STYLE.get(event.severity, "white")
        act_style = _ACTION_STYLE.get(event.action, "white")
        self._console.print(
            f"[{act_style}] {event.action.value} [/] "
            f"[{sev_style}]{event.severity.value}[/] "
            f"[bold]{event.rule_id}[/] ({event.rule_name}) | "
            f"dir={event.direction} tool={event.tool_name or '-'} "
            f"match=[dim]{event.redacted_match}[/]"
        )
