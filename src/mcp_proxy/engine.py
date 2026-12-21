from __future__ import annotations

import base64
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from mcp_proxy.schemas import DetectionRule, RulesConfig, SecurityEvent

# Heurystyczne wzorce potencjalnie zakodowanych payloadów
_B64_PATTERN = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
_HEX_PATTERN = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_ENTROPY_TOKEN_PATTERN = re.compile(r"[^\s\"'`(){}\[\],;]{20,}")


def shannon_entropy(data: str) -> float:
    """Oblicza entropię Shannona (w bitach na znak) dla podanego ciągu."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def redact_secret(value: str, visible_prefix: int = 4, visible_suffix: int = 4) -> str:
    """Maskuje wrażliwy ciąg znaków, aby był bezpieczny dla logów SIEM/SOC."""
    if len(value) <= visible_prefix + visible_suffix:
        return "*" * len(value)
    return f"{value[:visible_prefix]}****{value[-visible_suffix:]}"


def _try_decode_base64(token: str) -> str | None:
    try:
        padded = token + "=" * (-len(token) % 4)
        decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        if decoded.isprintable() and len(decoded) >= 6:
            return decoded
    except Exception:
        return None
    return None


def _try_decode_hex(token: str) -> str | None:
    try:
        decoded = bytes.fromhex(token).decode("utf-8")
        if decoded.isprintable() and len(decoded) >= 6:
            return decoded
    except Exception:
        return None
    return None


def extract_variants(text: str, max_depth: int = 2) -> list[tuple[str, str]]:
    """Zwraca listę par (opis_warstwy, tekst) zawierającą oryginał oraz odkodowane warianty."""
    variants: list[tuple[str, str]] = [("raw", text)]
    seen: set[str] = {text}

    current_layer: list[tuple[str, str]] = [("raw", text)]
    for depth in range(1, max_depth + 1):
        next_layer: list[tuple[str, str]] = []
        for label, content in current_layer:
            # 1. URL-decoding
            url_decoded = unquote(content)
            if url_decoded != content and url_decoded not in seen:
                seen.add(url_decoded)
                item = (f"{label}->url(d{depth})", url_decoded)
                variants.append(item)
                next_layer.append(item)

            # 2. Base64
            for match in _B64_PATTERN.findall(content):
                b64_decoded = _try_decode_base64(match)
                if b64_decoded and b64_decoded not in seen:
                    seen.add(b64_decoded)
                    item = (f"{label}->b64(d{depth})", b64_decoded)
                    variants.append(item)
                    next_layer.append(item)

            # 3. Hex
            for match in _HEX_PATTERN.findall(content):
                hex_decoded = _try_decode_hex(match)
                if hex_decoded and hex_decoded not in seen:
                    seen.add(hex_decoded)
                    item = (f"{label}->hex(d{depth})", hex_decoded)
                    variants.append(item)
                    next_layer.append(item)

        current_layer = next_layer
        if not current_layer:
            break

    return variants


class DetectionEngine:
    """Silnik detekcji oparty na regułach YAML, deobfuskacji i analizie entropii."""

    def __init__(self, rules: list[DetectionRule]) -> None:
        self.rules = [r for r in rules if r.enabled]
        self._compiled: dict[str, list[re.Pattern[str]]] = {
            rule.id: [re.compile(p, re.IGNORECASE) for p in rule.patterns]
            for rule in self.rules
        }

    @classmethod
    def from_yaml(cls, path: str | Path) -> DetectionEngine:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        config = RulesConfig.model_validate(raw)
        return cls(config.rules)

    def inspect_text(
        self,
        text: str,
        *,
        session_id: str,
        direction: str,
        rpc_method: str | None = None,
        tool_name: str | None = None,
    ) -> list[SecurityEvent]:
        """Skanuje tekst (oraz jego odkodowane warianty) i zwraca listę zdarzeń SOC."""
        if not text:
            return []

        events: list[SecurityEvent] = []
        variants = extract_variants(text)

        for rule in self.rules:
            matched_for_rule = False

            # A. Dopasowanie wzorców regex
            for layer, content in variants:
                for pattern in self._compiled[rule.id]:
                    match = pattern.search(content)
                    if match:
                        raw_hit = match.group(0)
                        hit_entropy = round(shannon_entropy(raw_hit), 3)
                        if rule.min_entropy is not None and hit_entropy < rule.min_entropy:
                            continue

                        events.append(
                            SecurityEvent(
                                session_id=session_id,
                                direction=direction,
                                rpc_method=rpc_method,
                                tool_name=tool_name,
                                rule_id=rule.id,
                                rule_name=rule.name,
                                category=rule.category,
                                severity=rule.severity,
                                action=rule.action,
                                redacted_match=redact_secret(raw_hit),
                                entropy=hit_entropy,
                                owasp_llm=rule.owasp_llm,
                                mitre_attack=rule.mitre_attack,
                                metadata={"layer": layer, "match_length": len(raw_hit)},
                            )
                        )
                        matched_for_rule = True
                        break
                if matched_for_rule:
                    break

            # B. Reguły oparte wyłącznie o wysoką entropię (bez wzorca regex)
            if not matched_for_rule and not rule.patterns and rule.min_entropy is not None:
                for layer, content in variants:
                    for token in _ENTROPY_TOKEN_PATTERN.findall(content):
                        token_entropy = round(shannon_entropy(token), 3)
                        if token_entropy >= rule.min_entropy:
                            events.append(
                                SecurityEvent(
                                    session_id=session_id,
                                    direction=direction,
                                    rpc_method=rpc_method,
                                    tool_name=tool_name,
                                    rule_id=rule.id,
                                    rule_name=rule.name,
                                    category=rule.category,
                                    severity=rule.severity,
                                    action=rule.action,
                                    redacted_match=redact_secret(token),
                                    entropy=token_entropy,
                                    owasp_llm=rule.owasp_llm,
                                    mitre_attack=rule.mitre_attack,
                                    metadata={"layer": layer, "match_length": len(token)},
                                )
                            )
                            matched_for_rule = True
                            break
                    if matched_for_rule:
                        break

        return events


def flatten_strings(obj: Any) -> list[str]:
    """Rekurencyjnie wyciąga wszystkie wartości tekstowe z JSON-RPC payloadu."""
    result: list[str] = []
    if isinstance(obj, str):
        result.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            result.extend(flatten_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            result.extend(flatten_strings(item))
    return result
