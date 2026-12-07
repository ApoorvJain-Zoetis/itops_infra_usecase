"""Classify Lenovo node restoration evidence using the ordered SOP decision table."""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


TOOL_NAME = "itops_diag_lenovo_restoration_tool"
SOP_VARIANT = "SCN001_NODE_DOWN_LENOVO"
DEFAULT_ROUTE_KEY = "PHYSICAL|LENOVO|LINUX|HOST_UNREACHABLE"

FACT_STEPS = {
    "xcc.power_state": "xcc_status",
    "xcc.health": "xcc_status",
    "xcc.event.hardware_fault": "xcc_events",
    "xcc.event.psu_fault": "xcc_events",
    "xcc.event.thermal": "xcc_events",
    "ssh.reachable": "ssh_login",
    "console.frozen": "xcc_console",
    "console.kernel_panic": "xcc_console",
    "console.boot_error": "xcc_console",
    "tools.heartbeat": "tools_status",
    "dns.resolves": "dns_lookup",
    "net.ping_ok": "ping",
}
DECISION_FACTS = tuple(FACT_STEPS)
HARDWARE_EVENT_FACTS = (
    "xcc.event.hardware_fault",
    "xcc.event.psu_fault",
    "xcc.event.thermal",
)
CONSOLE_ERROR_FACTS = (
    "console.frozen",
    "console.kernel_panic",
    "console.boot_error",
)

RULES = (
    {
        "row": 1,
        "name": "node_down",
        "classification": "GENUINE_NODE_DOWN",
        "action": (
            "Power on through XCC (no approval required). If power-on fails, "
            "investigate and open a hardware ticket with Lenovo."
        ),
        "type": "REMEDIATE_MANUAL",
        "approval_required": False,
        "rca_needed": False,
        "notify": "-",
    },
    {
        "row": 2,
        "name": "hardware_issue",
        "classification": "GENUINE_HARDWARE_ISSUE",
        "action": "Capture the relevant logs and raise a ticket with Lenovo hardware support.",
        "type": "ESCALATE",
        "approval_required": False,
        "rca_needed": False,
        "notify": "Lenovo hardware support",
    },
    {
        "row": 3,
        "name": "false_alert",
        "classification": "FALSE_ALERT",
        "action": (
            "Document the checks and close as false positive after confirming "
            "the alert has cleared."
        ),
        "type": "VERIFY",
        "approval_required": False,
        "rca_needed": False,
        "notify": "-",
    },
    {
        "row": 4,
        "name": "possible_hardware_issue",
        "classification": "POSSIBLE_HARDWARE_ISSUE",
        "action": "Refer to the SME with all evidence collected.",
        "type": "ESCALATE",
        "approval_required": False,
        "rca_needed": False,
        "notify": "SME",
    },
    {
        "row": 5,
        "name": "os_hang_console",
        "classification": "POSSIBLE_OS_HANG",
        "action": (
            "Retry access. If still unavailable, notify the HPC team and reboot "
            "from XCC only with approval."
        ),
        "type": "REMEDIATE_MANUAL",
        "approval_required": True,
        "rca_needed": True,
        "notify": "HPC team",
    },
    {
        "row": 6,
        "name": "network_issue",
        "classification": "POSSIBLE_NETWORK_ISSUE",
        "action": (
            "Route to the network team with the DNS, ping, XCC status and timing evidence."
        ),
        "type": "ESCALATE",
        "approval_required": False,
        "rca_needed": False,
        "notify": "Network team",
    },
    {
        "row": 7,
        "name": "os_hang_no_console_sign",
        "classification": "POSSIBLE_OS_HANG",
        "action": (
            "Retry access. If still unavailable, notify the HPC team and reboot "
            "from XCC only with approval."
        ),
        "type": "REMEDIATE_MANUAL",
        "approval_required": True,
        "rca_needed": True,
        "notify": "HPC team",
    },
    {
        "row": 8,
        "name": "no_match_refer_to_sme",
        "classification": "UNCLASSIFIED",
        "action": "Refer to the SME with all evidence collected.",
        "type": "ESCALATE",
        "approval_required": False,
        "rca_needed": True,
        "notify": "SME",
    },
)


def _flatten_facts(value: Any, prefix: str = "") -> dict[str, Any]:
    flattened: dict[str, Any] = {}
    if not isinstance(value, dict):
        return flattened

    for key, item in value.items():
        fact_name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, dict):
            flattened.update(_flatten_facts(item, fact_name))
        else:
            flattened[fact_name] = item
    return flattened


def _collect_fact_sources(
    payload: Any, step: str = "evidence"
) -> list[tuple[dict[str, Any], str]]:
    sources: list[tuple[dict[str, Any], str]] = []
    if isinstance(payload, list):
        for item in payload:
            sources.extend(_collect_fact_sources(item, step))
        return sources
    if not isinstance(payload, dict):
        return sources

    current_step = str(payload.get("step") or payload.get("name") or step)
    for key, value in payload.items():
        if key == "facts" and isinstance(value, dict):
            sources.append((_flatten_facts(value), current_step))
        elif key in {
            "diagnostics",
            "evidence",
            "output",
            "outputs",
            "results",
            "steps",
            "tool_outputs",
        } and isinstance(value, (dict, list)):
            sources.extend(_collect_fact_sources(value, current_step))
    return sources


def _normalize_value(fact: str, value: Any) -> Any:
    if fact == "xcc.power_state" and isinstance(value, str):
        return value.strip().casefold()
    if isinstance(value, str) and value.strip().casefold() in {"true", "false"}:
        return value.strip().casefold() == "true"
    return value


def _get_facts(payload: Any) -> tuple[dict[str, Any], dict[str, str]]:
    fact_values: dict[str, Any] = {}
    fact_steps: dict[str, str] = {}
    for source, source_step in _collect_fact_sources(payload):
        for fact in DECISION_FACTS:
            if fact in source:
                fact_values[fact] = _normalize_value(fact, source[fact])
                fact_steps[fact] = (
                    source_step if source_step != "evidence" else FACT_STEPS[fact]
                )

    if isinstance(payload, dict):
        for fact in DECISION_FACTS:
            if fact in payload:
                fact_values[fact] = _normalize_value(fact, payload[fact])
                fact_steps[fact] = FACT_STEPS[fact]
    return fact_values, fact_steps


def _status_is(value: Any, *expected: str) -> bool:
    return isinstance(value, str) and value.strip().casefold() in {
        item.casefold() for item in expected
    }


def _has_hardware_event(facts: dict[str, Any]) -> bool:
    return any(facts.get(fact) is True for fact in HARDWARE_EVENT_FACTS)


def _has_console_error(facts: dict[str, Any]) -> bool:
    return any(facts.get(fact) is True for fact in CONSOLE_ERROR_FACTS)


def _console_is_normal(facts: dict[str, Any]) -> bool:
    return all(facts.get(fact) is False for fact in CONSOLE_ERROR_FACTS)


def _matches_node_down(facts: dict[str, Any]) -> bool:
    return _status_is(facts.get("xcc.power_state"), "off")


def _matches_hardware_issue(facts: dict[str, Any]) -> bool:
    return _has_hardware_event(facts)


def _matches_false_alert(facts: dict[str, Any]) -> bool:
    return (
        facts.get("ssh.reachable") is True
        and _status_is(facts.get("xcc.health"), "OK")
        and _status_is(facts.get("xcc.power_state"), "on")
        and _console_is_normal(facts)
    )


def _matches_possible_hardware_issue(facts: dict[str, Any]) -> bool:
    return (
        facts.get("ssh.reachable") is True
        and (
            _status_is(facts.get("xcc.health"), "Warning", "Critical")
            or _has_hardware_event(facts)
            or _has_console_error(facts)
        )
    )


def _matches_os_hang_console(facts: dict[str, Any]) -> bool:
    return (
        facts.get("ssh.reachable") is False
        and (
            _has_console_error(facts)
            or _status_is(facts.get("tools.heartbeat"), "gray")
        )
    )


def _matches_network_issue(facts: dict[str, Any]) -> bool:
    return (
        facts.get("ssh.reachable") is False
        and _console_is_normal(facts)
        and _status_is(facts.get("tools.heartbeat"), "green")
        and (
            facts.get("dns.resolves") is False
            or facts.get("net.ping_ok") is False
        )
    )


def _matches_os_hang_no_console_sign(facts: dict[str, Any]) -> bool:
    return (
        facts.get("ssh.reachable") is False
        and _console_is_normal(facts)
        and facts.get("dns.resolves") is True
        and facts.get("net.ping_ok") is True
    )


def classify_restoration(payload: Any) -> dict[str, Any]:
    """Return the standard restoration decision envelope for collected evidence."""
    if not isinstance(payload, (dict, list)):
        raise ValueError("Evidence input must be a JSON object or array.")

    facts, fact_steps = _get_facts(payload)
    matchers = (
        _matches_node_down,
        _matches_hardware_issue,
        _matches_false_alert,
        _matches_possible_hardware_issue,
        _matches_os_hang_console,
        _matches_network_issue,
        _matches_os_hang_no_console_sign,
    )
    selected = next(
        (rule for rule, matcher in zip(RULES, matchers) if matcher(facts)),
        RULES[-1],
    )

    route_key = (
        payload.get("route_key", DEFAULT_ROUTE_KEY)
        if isinstance(payload, dict)
        else DEFAULT_ROUTE_KEY
    )
    restoration = {
        "tool": TOOL_NAME,
        "sop_variant": SOP_VARIANT,
        "route_key": route_key,
        "decided_at": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "status": "MATCHED",
        "matched_row": {"row": selected["row"], "name": selected["name"]},
        "classification": selected["classification"],
        "recommendation": {
            "action": selected["action"],
            "type": selected["type"],
            "approval_required": selected["approval_required"],
            "notify": selected["notify"],
        },
        "rca_needed": selected["rca_needed"],
        "facts_used": [
            {"fact": fact, "value": facts[fact], "step": fact_steps[fact]}
            for fact in DECISION_FACTS
            if fact in facts
        ],
        "facts_missing": [fact for fact in DECISION_FACTS if fact not in facts],
    }
    return {"restoration": restoration}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_file", nargs="?", help="JSON evidence file (defaults to stdin)")
    args = parser.parse_args()

    try:
        if args.input_file:
            payload = json.loads(Path(args.input_file).read_text(encoding="utf-8"))
        else:
            payload = json.load(sys.stdin)
        result = classify_restoration(payload)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
