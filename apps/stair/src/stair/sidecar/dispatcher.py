"""Dispatch STAIR actions to sysarmor's Response Command HTTP API.

Reuses sysarmor's existing Create → Policy → Approval → Gateway → Agent
channel. No second delivery path is created.
"""

from __future__ import annotations

import json
import time
from typing import Any

import requests

from stair.sidecar.action_mapper import map_action


class ResponseDispatcher:
    """Send Structured Response Actions to sysarmor as Response Commands."""

    def __init__(self, base_url: str, token: str, timeout: float = 10) -> None:
        self._base_url = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        self._timeout = timeout

    def dispatch_action(self, stair_action: dict[str, Any], agent_id: str, tenant_id: str = "default") -> str:
        """Map and POST a STAIR action to sysarmor /responses, return response_id."""
        mapped = map_action(stair_action)
        body = {
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "action": mapped["action"],
            "mode": mapped["mode"],
            "target": mapped["target"],
            "reason": mapped["reason"],
            "capability": mapped["capability"],
            "args": mapped["args"],
        }
        resp = requests.post(
            f"{self._base_url}/api/v1/responses",
            json=body, headers=self._headers, timeout=self._timeout,
        )
        resp.raise_for_status()
        result = resp.json()
        return str(result.get("response_id") or "")

    def poll_ack(self, response_id: str, timeout: float = 60, interval: float = 2) -> dict[str, Any]:
        """GET /responses until status=acked or timeout, return the command."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            resp = requests.get(
                f"{self._base_url}/api/v1/responses/{response_id}",
                headers=self._headers, timeout=self._timeout,
            )
            if resp.status_code == 200:
                command = resp.json()
                status = str(command.get("status") or "").lower()
                if status in {"acked", "acknowledged", "completed"}:
                    return _enrich_with_effect(command)
            time.sleep(interval)
        return {}


def _enrich_with_effect(command: dict[str, Any]) -> dict[str, Any]:
    """Parse effect label from ack message (M5 effect_check writes effect=...)."""
    message = str(command.get("message") or "")
    effect = ""
    for token in message.split():
        if token.startswith("effect="):
            effect = token.split("=", 1)[1].strip()
            break
    command["effect_label"] = effect
    command["executed"] = command.get("executed", False)
    command["accepted"] = command.get("accepted", False)
    return command
