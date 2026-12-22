"""
investigation_service.py

Framework-agnostic bridge between any UI / API and the Coordinator.

It runs one investigation and turns the Coordinator's raw result into a
clean "view model" dict (report, agents, evidence, timeline, runtime).
No Streamlit, no FastAPI: both front ends can use it.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime
from typing import Any, Dict, List

from coordinator import Coordinator
from phishing_agent import PhishingAgent
from soc.soc_agent import SOCAgent
from threat_hunter.threat_agent import ThreatHunterAgent


# The Coordinator keeps per-run state on the instance and clears the global
# shared_memory at the start of every investigation, so two investigations
# must never run at the same time in one process. This lock enforces that.
_RUN_LOCK = threading.Lock()

_phishing: PhishingAgent | None = None
_coordinator: Coordinator | None = None


def _get_coordinator() -> tuple[Coordinator, PhishingAgent]:
    """Create the agents once, on first use (needs the API keys)."""

    global _phishing, _coordinator

    if _coordinator is None:
        _phishing = PhishingAgent()
        _coordinator = Coordinator(
            phishing_agent=_phishing,
            threat_agent=ThreatHunterAgent(),
            soc_agent=SOCAgent(),
        )

    return _coordinator, _phishing


def run_investigation(query: str) -> Dict[str, Any]:
    """
    Run one full investigation and return the dashboard view model.

    Blocks until the investigation finishes. Calls are serialised.
    """

    with _RUN_LOCK:
        coordinator, phishing = _get_coordinator()

        start = time.time()
        result = coordinator.investigate(query)
        elapsed = time.time() - start

        case_evidence = phishing.extract_case_evidence(query or "")

    return build_view_model(result, case_evidence, elapsed)


# ----------------------------------------------------------------------
# Result -> view model
# ----------------------------------------------------------------------

_DOMAIN_KEYS = {"domain", "domains", "sender_domain", "reply_to_domain"}
_URL_KEYS = {"url", "urls"}
_IP_KEYS = {"ip", "ips", "ip_address", "ip_addresses"}
_USER_KEYS = {"user", "users"}
_PROCESS_KEYS = {"process", "processes"}
_SKIPPED_KEYS = {
    "sender",
    "reply_to",
    "attachments",
    "ioc_count",
    "attachment_present",
}


def _dedupe(values: List[Any]) -> List[str]:
    return list(dict.fromkeys(map(str, values)))


def _build_evidence(
    artifacts: Dict[str, Any],
    case_evidence: Dict[str, Any],
) -> Dict[str, Any]:

    domains = list(case_evidence.get("domains", []))
    urls = list(case_evidence.get("urls", []))
    ips = list(case_evidence.get("ips", []))
    users = list(case_evidence.get("users", []))
    processes: List[Any] = []
    other: List[Dict[str, Any]] = []

    for key, values in (artifacts or {}).items():

        if not isinstance(values, list):
            values = [values]

        for value in values:

            items = value if isinstance(value, list) else [value]

            for item in items:

                if key in _DOMAIN_KEYS:
                    domains.append(item)
                elif key in _URL_KEYS:
                    urls.append(item)
                elif key in _IP_KEYS:
                    ips.append(item)
                elif key in _USER_KEYS:
                    users.append(item)
                elif key in _PROCESS_KEYS:
                    processes.append(item)
                elif key not in _SKIPPED_KEYS:
                    other.append({key: item})

    # Specialists often report the same artifact more than once.
    unique_other = list({
        json.dumps(item, sort_keys=True, default=str): item
        for item in other
    }.values())

    return {
        "domains": _dedupe(domains),
        "urls": _dedupe(urls),
        "ips": _dedupe(ips),
        "users": _dedupe(users),
        "processes": _dedupe(processes),
        "artifacts": unique_other,
    }


def _agent_key(name: str) -> str | None:

    name = (name or "").lower()

    if "phishing" in name:
        return "phishing"
    if "threat" in name:
        return "threat"
    if "soc" in name:
        return "soc"
    return None


def _display_status(status: str) -> str:

    return {
        "completed": "Completed",
        "tool_limit_exceeded": "Partial",
        "error": "Failed",
    }.get(status, (status or "unknown").title())


def _build_agents(wrapper_history: List[Dict[str, Any]]) -> Dict[str, Any]:

    agents: Dict[str, Any] = {}

    for wrapper in wrapper_history or []:

        key = _agent_key(wrapper.get("agent", ""))

        if key is None:
            continue

        agent_result = wrapper.get("result", {}) or {}

        agents[key] = {
            "status": _display_status(wrapper.get("status", "unknown")),
            "risk": agent_result.get("risk", "-"),
            "confidence": agent_result.get("confidence", None),
            "summary": agent_result.get("summary", "No analysis available."),
            "tools": wrapper.get("tools_used", []),
        }

    return agents


def build_view_model(
    result: Dict[str, Any],
    case_evidence: Dict[str, Any],
    elapsed_seconds: float,
) -> Dict[str, Any]:
    """Shape the Coordinator's raw result for a front end."""

    failed_run = result.get("status") == "FAILED"

    executive = result.get("executive_report", {}) or {}
    runtime = result.get("runtime", {}) or {}

    report = {
        "overall_risk": result.get("overall_risk", "Unknown"),
        "confidence": result.get("overall_confidence", 0),
        "verdict": executive.get("final_verdict", "Pending"),
        "executive_summary": executive.get(
            "executive_summary",
            "No executive summary available.",
        ),
        "recommendations": executive.get("recommended_actions", []),
    }

    now = datetime.now().strftime("%H:%M:%S")

    timeline = [
        {
            "time": now,
            "agent": event.get("agent", "Unknown"),
            "status": event.get("status", ""),
            "task": event.get("task", ""),
        }
        for event in result.get("execution_graph", []) or []
    ]

    return {
        "ok": not failed_run,
        "error": result.get("error") if failed_run else None,
        "report": report,
        "runtime": {
            "agents_executed": runtime.get("completed_agents", 0),
            "tools_executed": runtime.get("tools_executed", 0),
            "plans_generated": runtime.get("plans_generated", 0),
            "runtime_seconds": round(elapsed_seconds, 2),
        },
        "agents": _build_agents(result.get("wrapper_history", [])),
        "completed_agents": sorted(
            a.lower() for a in result.get("completed_agents", []) or []
        ),
        "failed_agents": sorted(
            a.lower() for a in result.get("failed_agents", []) or []
        ),
        "timeline": timeline,
        "evidence": _build_evidence(
            result.get("artifacts", {}),
            case_evidence,
        ),
        "raw": result,
    }
