"""Zero-dependency Python 3.10+ SDK for OpenVeto Human Sidecar (HHP v1.0).

Uses only the Python standard library (`urllib.request`, `urllib.parse`, `json`, `os`).
Plaintext OTPs, TOTP codes, and vault secrets never enter LLM context.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional


class OpenVetoError(RuntimeError):
    """Raised when OpenVeto Hub rejects or cannot complete a handoff."""

    def __init__(self, message: str, status_code: int = 0, code: str = "VETO_ERROR"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class OpenVetoClient:
    """Zero-dependency HHP v1.0 HTTP client for browser-use, Playwright, LangGraph, CrewAI & custom agents."""

    def __init__(
        self,
        hub_url: Optional[str] = None,
        token: Optional[str] = None,
        agent: str = "openveto-python",
        runtime_path: Optional[str] = None,
        timeout_sec: int = 180,
    ) -> None:
        resolved_url = hub_url or os.environ.get("OPENVETO_HUB_URL") or os.environ.get("OPENTIARA_HUB_URL")
        resolved_token = token or os.environ.get("OPENVETO_TOKEN") or os.environ.get("OPENTIARA_TOKEN")

        if not resolved_url or not resolved_token:
            rt_path = runtime_path or os.environ.get("OPENVETO_RUNTIME_PATH") or os.environ.get("OPENTIARA_RUNTIME_PATH")
            if not rt_path:
                veto_rt = os.path.join(os.path.expanduser("~"), ".openveto", "runtime.json")
                legacy_rt = os.path.join(os.path.expanduser("~"), ".opentiara", "runtime.json")
                rt_path = veto_rt if os.path.isfile(veto_rt) or not os.path.isfile(legacy_rt) else legacy_rt
            if os.path.isfile(rt_path):
                with open(rt_path, "r", encoding="utf-8") as fh:
                    info = json.load(fh)
                resolved_url = resolved_url or info.get("baseUrl")
                resolved_token = resolved_token or info.get("token")

        if not resolved_url or not resolved_token:
            raise OpenVetoError(
                "OpenVeto Hub URL and token not configured. Start `npx -y opentiara` or set OPENVETO_HUB_URL & OPENVETO_TOKEN.",
                code="HUB_UNCONFIGURED",
            )

        self.hub_url = resolved_url.rstrip("/")
        self.token = resolved_token
        self.agent = agent
        self.timeout_sec = timeout_sec

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.hub_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body)
            except Exception:
                parsed = {"error": body}
            raise OpenVetoError(
                parsed.get("error", f"HTTP {exc.code}"),
                status_code=exc.code,
                code=parsed.get("code", f"HTTP_{exc.code}"),
            ) from exc
        except urllib.error.URLError as exc:
            raise OpenVetoError(f"Failed to reach OpenVeto Hub: {exc.reason}", code="HUB_UNREACHABLE") from exc

    def status(self, *, light: bool = False) -> Dict[str, Any]:
        return self._request("GET", "/api/status?light=1" if light else "/api/status")

    def list_handoffs(self) -> List[Dict[str, Any]]:
        return self._request("GET", "/api/handoffs").get("handoffs", [])

    def get_ticket(self, ticket_id: str) -> Dict[str, Any]:
        encoded = urllib.parse.quote(ticket_id, safe="")
        return self._request("GET", f"/api/handoffs/{encoded}").get("ticket", {})

    def request_blind_otp(
        self,
        origin: str,
        selector: str,
        *,
        tab_url: Optional[str] = None,
        service_hint: str = "",
        timeout_sec: int = 120,
        wait: bool = True,
    ) -> Dict[str, Any]:
        res = self._request(
            "POST",
            "/api/handoffs",
            {
                "kind": "blind_otp",
                "agent": self.agent,
                "origin": origin,
                "selector": selector,
                "tab_url": tab_url,
                "service_hint": service_hint,
                "timeout_sec": timeout_sec,
                "wait": wait,
            },
        )
        return res.get("result", res)

    def request_blind_totp(
        self,
        origin: str,
        vault_ref: str,
        selector: str,
        *,
        tab_url: Optional[str] = None,
        require_approval: bool = False,
        timeout_sec: int = 60,
        wait: bool = True,
    ) -> Dict[str, Any]:
        res = self._request(
            "POST",
            "/api/handoffs",
            {
                "kind": "blind_totp",
                "agent": self.agent,
                "origin": origin,
                "vault_ref": vault_ref,
                "selector": selector,
                "tab_url": tab_url,
                "require_approval": require_approval,
                "timeout_sec": timeout_sec,
                "wait": wait,
            },
        )
        return res.get("result", res)

    def request_blind_fill(
        self,
        origin: str,
        vault_ref: str,
        selector: str,
        *,
        tab_url: Optional[str] = None,
        require_approval: bool = True,
        timeout_sec: int = 120,
        wait: bool = True,
    ) -> Dict[str, Any]:
        res = self._request(
            "POST",
            "/api/handoffs",
            {
                "kind": "blind_fill",
                "agent": self.agent,
                "origin": origin,
                "vault_ref": vault_ref,
                "selector": selector,
                "tab_url": tab_url,
                "require_approval": require_approval,
                "timeout_sec": timeout_sec,
                "wait": wait,
            },
        )
        return res.get("result", res)

    def request_approval(
        self,
        action: str,
        summary: str,
        *,
        origin: str = "",
        risk_level: str = "high",
        bound_params: Optional[Dict[str, Any]] = None,
        tab_url: Optional[str] = None,
        timeout_sec: int = 300,
        wait: bool = True,
    ) -> Dict[str, Any]:
        res = self._request(
            "POST",
            "/api/handoffs",
            {
                "kind": "approval",
                "agent": self.agent,
                "action": action,
                "summary": summary,
                "origin": origin,
                "risk_level": risk_level,
                "bound_params": bound_params,
                "tab_url": tab_url,
                "timeout_sec": timeout_sec,
                "wait": wait,
            },
        )
        return res.get("result", res)

    def verify_execution(
        self,
        ticket_id: str,
        *,
        action: Optional[str] = None,
        origin: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        encoded = urllib.parse.quote(ticket_id, safe="")
        return self._request(
            "POST",
            f"/api/handoffs/{encoded}/verify-execution",
            {
                "action": action,
                "origin": origin,
                "params": params,
            },
        )

    def request_takeover(
        self,
        reason: str,
        *,
        tab_url: Optional[str] = None,
        max_duration_sec: int = 180,
        wait: bool = True,
    ) -> Dict[str, Any]:
        res = self._request(
            "POST",
            "/api/handoffs",
            {
                "kind": "takeover",
                "agent": self.agent,
                "reason": reason,
                "tab_url": tab_url,
                "max_duration_sec": max_duration_sec,
                "wait": wait,
            },
        )
        return res.get("result", res)

    def audit_log(self, *, limit: int = 100) -> Dict[str, Any]:
        return self._request("GET", f"/api/audit?limit={int(limit)}")

    def kill_all(self) -> Dict[str, Any]:
        return self._request("POST", "/api/kill-all", {})


def register_browser_use_tools(controller: Any, client: Optional[OpenVetoClient] = None) -> OpenVetoClient:
    """Registers OpenVeto Blind OTP, Blind TOTP, Blind Fill, Approval & Takeover actions on a browser-use Controller."""
    tiara = client or OpenVetoClient(agent="browser-use")

    @controller.action("Request a zero-knowledge SMS/Push OTP directly into the browser without seeing the code")
    def tiara_request_blind_otp(origin: str, selector: str, service_hint: str = "") -> str:
        return json.dumps(tiara.request_blind_otp(origin, selector, service_hint=service_hint))

    @controller.action("Generate and blindly inject a local Authenticator TOTP code into Chrome with 0 B to LLM")
    def tiara_request_blind_totp(origin: str, vault_ref: str, selector: str) -> str:
        return json.dumps(tiara.request_blind_totp(origin, vault_ref, selector))

    @controller.action("Request a PAUSED_FOR_HUMAN local vault blind-fill without seeing the password")
    def tiara_request_blind_fill(origin: str, vault_ref: str, selector: str) -> str:
        return json.dumps(tiara.request_blind_fill(origin, vault_ref, selector))

    @controller.action("Pause in PAUSED_FOR_HUMAN and ask the human on their phone before irreversible actions")
    def tiara_request_approval(action: str, summary: str, origin: str = "", risk_level: str = "high") -> str:
        return json.dumps(tiara.request_approval(action, summary, origin=origin, risk_level=risk_level))

    @controller.action("Open a 5-second Live Touch Takeover mirror on the human's phone for CAPTCHA/Passkey/UI picks")
    def tiara_request_takeover(reason: str, tab_url: str = "") -> str:
        return json.dumps(tiara.request_takeover(reason, tab_url=tab_url or None))

    return tiara


def create_agent_tools(client: Optional[OpenVetoClient] = None) -> Dict[str, Callable[..., Dict[str, Any]]]:
    """Returns a framework-agnostic map of HHP v1.0 tool callables for LangGraph, CrewAI, or custom agents."""
    tiara = client or OpenVetoClient(agent="python-agent")
    return {
        "tiara_request_blind_otp": tiara.request_blind_otp,
        "tiara_request_blind_totp": tiara.request_blind_totp,
        "tiara_request_blind_fill": tiara.request_blind_fill,
        "tiara_request_approval": tiara.request_approval,
        "tiara_verify_execution": tiara.verify_execution,
        "tiara_request_takeover": tiara.request_takeover,
        "tiara_status": tiara.status,
    }


# Backward-compatible aliases for legacy OpenTiara imports
OpenTiaraError = OpenVetoError
OpenTiaraClient = OpenVetoClient
