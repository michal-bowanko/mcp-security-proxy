from __future__ import annotations

import asyncio
import json
import sys
import uuid
from typing import Any

from mcp_proxy.engine import DetectionEngine, flatten_strings
from mcp_proxy.schemas import Action, SecurityEvent
from mcp_proxy.telemetry import TelemetryLogger


def build_jsonrpc_block_response(msg: dict[str, Any], events: list[SecurityEvent]) -> bytes:
    """Tworzy poprawną odpowiedź błędu JSON-RPC 2.0, gdy żądanie zostaje zablokowane."""
    rule_ids = ", ".join(sorted({e.rule_id for e in events if e.action == Action.BLOCK}))
    payload = {
        "jsonrpc": "2.0",
        "id": msg.get("id"),
        "error": {
            "code": -32001,
            "message": f"Blocked by MCP Security Proxy (rules: {rule_ids})",
            "data": {"rules": rule_ids},
        },
    }
    return (json.dumps(payload) + "\n").encode("utf-8")


def inspect_jsonrpc_line(
    raw_line: bytes,
    *,
    engine: DetectionEngine,
    telemetry: TelemetryLogger,
    session_id: str,
    direction: str,
) -> tuple[bool, dict[str, Any] | None, list[SecurityEvent]]:
    """Analizuje pojedynczą linię JSON-RPC.

    Zwraca: (czy_zablokowac, sparsowany_json_lub_None, lista_zdarzen).
    """
    text = raw_line.decode("utf-8", errors="replace").strip()
    if not text:
        return False, None, []

    try:
        msg = json.loads(text)
    except json.JSONDecodeError:
        return False, None, []

    rpc_method = msg.get("method") if isinstance(msg, dict) else None
    tool_name: str | None = None
    if isinstance(msg, dict) and isinstance(msg.get("params"), dict):
        tool_name = msg["params"].get("name")

    events: list[SecurityEvent] = []
    for string_val in flatten_strings(msg):
        events.extend(
            engine.inspect_text(
                string_val,
                session_id=session_id,
                direction=direction,
                rpc_method=rpc_method,
                tool_name=tool_name,
            )
        )

    for event in events:
        telemetry.emit(event)

    should_block = any(e.action == Action.BLOCK for e in events)
    return should_block, msg if isinstance(msg, dict) else None, events


async def run_stdio_proxy(
    command: list[str],
    *,
    engine: DetectionEngine,
    telemetry: TelemetryLogger,
    session_id: str | None = None,
) -> int:
    """Uruchamia docelowy serwer MCP jako proces potomny i pośredniczy w STDIO."""
    sid = session_id or str(uuid.uuid4())[:8]
    proc = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=sys.stderr,
    )

    assert proc.stdin is not None and proc.stdout is not None

    async def client_to_server() -> None:
        loop = asyncio.get_running_loop()
        while True:
            raw_line = await loop.run_in_executor(None, sys.stdin.buffer.readline)
            if not raw_line:
                break
            blocked, msg, events = inspect_jsonrpc_line(
                raw_line,
                engine=engine,
                telemetry=telemetry,
                session_id=sid,
                direction="client_to_server",
            )
            if blocked and msg is not None and "id" in msg:
                sys.stdout.buffer.write(build_jsonrpc_block_response(msg, events))
                sys.stdout.buffer.flush()
                continue
            if not blocked:
                proc.stdin.write(raw_line)
                await proc.stdin.drain()
        proc.stdin.close()

    async def server_to_client() -> None:
        while True:
            raw_line = await proc.stdout.readline()
            if not raw_line:
                break
            blocked, msg, events = inspect_jsonrpc_line(
                raw_line,
                engine=engine,
                telemetry=telemetry,
                session_id=sid,
                direction="server_to_client",
            )
            if blocked and msg is not None and "id" in msg:
                sys.stdout.buffer.write(build_jsonrpc_block_response(msg, events))
                sys.stdout.buffer.flush()
                continue
            if not blocked:
                sys.stdout.buffer.write(raw_line)
                sys.stdout.buffer.flush()

    await asyncio.gather(client_to_server(), server_to_client())
    return await proc.wait()
