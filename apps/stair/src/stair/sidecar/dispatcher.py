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
    """Send Structured Response Actions to sysarmor as Response Commands.

    The manager JWT lives ~300s. Instead of restarting the process on every
    expiry, the token can be sourced from a file that an external keeper
    refreshes; it is re-read before every request and once more on a 401.
    """

    def __init__(self, base_url: str, token: str = "", token_file: str | None = None, timeout: float = 10) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._token_file = token_file
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        token = self._token
        if self._token_file:
            try:
                with open(self._token_file, encoding="utf-8") as handle:
                    fresh = handle.read().strip()
                if fresh:
                    token = fresh
            except OSError:
                pass
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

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
        for attempt in (1, 2):
            resp = requests.post(
                f"{self._base_url}/api/v1/responses",
                json=body, headers=self._headers(), timeout=self._timeout,
            )
            if resp.status_code == 401 and self._token_file and attempt == 1:
                continue
            resp.raise_for_status()
            break
        result = resp.json()
        return str(result.get("response_id") or "")

    def poll_ack(self, response_id: str, timeout: float = 60, interval: float = 2) -> dict[str, Any]:
        """Poll the responses list until the ack for response_id is observed.

        The manager only exposes the collection endpoint
        (GET /api/v1/responses), not a per-id detail route, so acks are
        located by scanning the list for the matching response_id.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            resp = requests.get(
                f"{self._base_url}/api/v1/responses",
                params={"limit": 50},
                headers=self._headers(), timeout=self._timeout,
            )
            if resp.status_code == 200:
                for item in resp.json():
                    command = item.get("command") or {}
                    if command.get("response_id") == response_id:
                        ack = item.get("ack") or {}
                        if ack.get("observed_at"):
                            return _enrich_with_effect(dict(ack))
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
