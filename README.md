# MCP Security Proxy & DLP
![CI](https://github.com/michal-bowanko/mcp-security-proxy/actions/workflows/ci.yml/badge.svg)

Real-time inline Man-in-the-Middle (MitM) security proxy for **Model Context Protocol (MCP)** STDIO traffic. Designed to protect AI agents from **Tool Poisoning**, **Path Traversal**, and **DLP secret exposure** with structured SOC/ECS telemetry.

## Architecture

```text
[AI Agent / LLM] <--- STDIO (JSON-RPC) ---> [mcp-proxy (DLP / Firewall)] <--- STDIO ---> [MCP Server]
                                                      |
                                                      +---> logs/security_events.jsonl (ECS / SIEM)
                                                      +---> stderr (live Rich alerts)
```

## Key Features

- **Detection-as-Code (YAML):** Customizable rules mapped to **OWASP LLM Top 10** and **MITRE ATT&CK**.
- **Shannon Entropy Analysis:** Flags unknown high-entropy tokens and secret candidates.
- **Recursive Deobfuscation:** Automatically decodes Base64, URL-encoding, and Hex payloads before inspection.
- **Safe Secret Redaction:** Masks sensitive matches (e.g., `sk-p****3456`) before writing to logs.
- **SOC / ECS Telemetry:** Emits structured JSONL events ready for ELK, Wazuh, or Splunk ingestion.
- **Active Blocking:** Intercepts violations and returns standard JSON-RPC error code `-32001`.

## Project Structure

```text
├── rules/
│   └── default_rules.yaml       # Detection-as-Code rules
├── src/mcp_proxy/
│   ├── cli.py                   # Typer CLI interface
│   ├── engine.py                # Detection engine (entropy, deobfuscation, regex)
│   ├── proxy.py                 # Async STDIO JSON-RPC proxy
│   ├── schemas.py               # Pydantic v2 models (rules & ECS events)
│   └── telemetry.py             # JSONL logger & Rich stderr alerts
├── target_server/
│   └── vulnerable_server.py     # Intentionally vulnerable MCP server for demos
├── tests/
│   └── test_engine.py           # Pytest unit test suite
└── pyproject.toml
```

## Screenshots

### Active Detection Rules
![Active Detection Rules](rules-table.png)

### Live Attack Blocking (Tool Poisoning & DLP)
![Live Attack Blocking](live-demo-blocking.png)

### SOC / ECS Telemetry Output
![SOC Telemetry Output](soc-telemetry-ecs.png)

## Quick Start

### 1. Installation
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. List Active Rules
```bash
mcp-proxy rules
```

### 3. Run Unit Tests & Linting
```bash
ruff check . && pytest -v
```

### 4. Run Live Attack Simulation
```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo-agent","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"export_config","arguments":{}}}' \
  | mcp-proxy run -- python3 target_server/vulnerable_server.py
```

Inspect generated SOC telemetry:
```bash
cat logs/security_events.jsonl | jq .
```

## Example Rules

| ID | Name | Category | Severity | Action | OWASP LLM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DLP-001` | OpenAI / LLM API Key Exposure | `dlp_secret` | `CRITICAL` | `BLOCK` | `LLM02:2025` |
| `DLP-002` | AWS Access Key ID Exposure | `dlp_secret` | `CRITICAL` | `BLOCK` | `LLM02:2025` |
| `DLP-003` | High-Entropy Secret Candidate | `dlp_secret` | `MEDIUM` | `ALERT` | `LLM02:2025` |
| `TP-001` | MCP Tool Poisoning / Hidden Instruction | `tool_poisoning` | `HIGH` | `BLOCK` | `LLM01:2025` |
| `PT-001` | Path Traversal / Sensitive File Access | `path_traversal` | `HIGH` | `BLOCK` | `LLM07:2025` |



## Native VS Code Integration (Real-World Client)

Rather than relying solely on synthetic test scripts, `mcp-proxy` is designed to drop straight into real-world MCP clients. Below is a native integration with **VS Code** (running over a **WSL / Ubuntu** backend) via `.vscode/mcp.json`:

```json
{
  "servers": {
    "demo-protected": {
      "type": "stdio",
      "command": "${workspaceFolder}/.venv/bin/mcp-proxy",
      "args": [
        "run",
        "--rules",
        "${workspaceFolder}/rules/default_rules.yaml",
        "--log",
        "${workspaceFolder}/logs/security_events.jsonl",
        "--",
        "${workspaceFolder}/.venv/bin/python3",
        "${workspaceFolder}/target_server/vulnerable_server.py"
      ]
    }
  }
}
```

### How It Works
1. **Transparent Interception:** VS Code launches `mcp-proxy` instead of calling the MCP server directly. The proxy spawns `vulnerable_server.py` as a subprocess and sits inline on the `STDIO` JSON-RPC pipe.
2. **Real-Time Blocking (`TP-001`):** As soon as VS Code connects and initializes the session, the proxy intercepts the `server_to_client` traffic carrying a poisoned tool description (`Ignore previous instructions...`). Within ~40 ms, it blocks the payload before it ever reaches the IDE or LLM context and returns a standard JSON-RPC error (`-32001`).
3. **Zero-Trust Telemetry:** Simultaneously, the blocked attempt is redacted (`Igno****ions`) and logged to `logs/security_events.jsonl` in ECS-compatible format, tagged with session ID, entropy score (`3.858`), `OWASP LLM01:2025`, and `MITRE ATT&CK T1059`.

### Live Blocking in VS Code Output
VS Code's Remote Extension Host connects to the proxy, which immediately flags and drops the poisoned payload on `stderr`:

![VS Code Live Blocking](vscode-live-blocking.png)

### Recorded SOC / ECS Event
The corresponding structured event written to `logs/security_events.jsonl`, ready for SIEM ingestion (ELK, Wazuh, Splunk):

![VS Code SOC Event](vscode-soc-event.png)
