"""Read-only Azure VM status, console, and Activity Log collector."""

from __future__ import annotations

import base64
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
from agentic_utils.middleware import AuthMiddleware
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

TOOL_NAME = "azure_vm_physical_checks_tool"
TOOL_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(TOOL_ROOT / ".env", override=False)

ARM_BASE_URL = "https://management.azure.com"
COMPUTE_API_VERSION = "2024-07-01"
RESOURCE_HEALTH_API_VERSION = "2026-07-01"
ACTIVITY_LOG_API_VERSION = "2015-04-01"
DEFAULT_TIMEOUT_S = 20
MAX_TIMEOUT_S = 60
DEFAULT_MAX_SERIAL_LOG_CHARS = 20_000
MAX_SERIAL_LOG_CHARS = 100_000
DEFAULT_ACTIVITY_LOOKBACK_HOURS = 24
MAX_ACTIVITY_LOOKBACK_HOURS = 720
MAX_BOOT_SCREENSHOT_BYTES = 5 * 1024 * 1024
SUPPORTED_OPERATIONS = {
    "physical_checks",
    "vm_status",
    "console_capture_text",
    "activity_log",
}

CONSOLE_SIGNATURES = {
    "hung": (
        "blocked for more than",
        "hung_task",
        "soft lockup",
        "hard lockup",
        "watchdog: bug",
    ),
    "crashed": (
        "kernel panic",
        "kernel BUG",
        "oops:",
        "bugcheck",
        "stop error",
        "blue screen",
    ),
    "boot_failed": (
        "no bootable device",
        "boot failed",
        "grub rescue",
        "emergency mode",
        "failed to start emergency shell",
        "failed to mount /",
        "failed to start operating system",
        "inaccessible_boot_device",
    ),
}

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(AuthMiddleware)


class ToolError(Exception):
    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
        }


def _validate_boot_diagnostics_url(sas_url: str) -> None:
    parsed = urlsplit(sas_url)
    allowed_suffixes = (
        ".blob.core.windows.net",
        ".blob.core.usgovcloudapi.net",
        ".blob.core.chinacloudapi.cn",
    )
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or not parsed.query
        or parsed.fragment
        or not parsed.hostname.lower().endswith(allowed_suffixes)
    ):
        raise ToolError(
            "AZURE_INVALID_RESPONSE",
            "Azure returned an invalid Boot Diagnostics blob URL",
        )


def _validate_continuation_url(next_link: Any) -> str:
    if not isinstance(next_link, str):
        raise ToolError(
            "AZURE_INVALID_RESPONSE",
            "Azure returned an invalid continuation URL",
        )
    parsed = urlsplit(next_link)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "management.azure.com"
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ToolError(
            "AZURE_INVALID_RESPONSE",
            "Azure returned an invalid continuation URL",
        )
    return next_link


def _validate_params(params: Any) -> tuple[dict[str, str], float, int, int]:
    if not isinstance(params, dict):
        raise ToolError("PARAM_INVALID", "params must be an object")

    scope_param_names = {"subscription_id", "resource_group"}
    supplied_scope = {
        key.upper()
        for key in params
        if isinstance(key, str) and key.lower() in scope_param_names
    }
    if supplied_scope:
        supplied_names = ", ".join(sorted(supplied_scope))
        raise ToolError(
            "PARAM_INVALID",
            f"Do not pass {supplied_names}; configure SUBSCRIPTION_ID in the tool .env",
        )

    subscription_id = os.getenv("SUBSCRIPTION_ID")
    if not isinstance(subscription_id, str) or not subscription_id.strip():
        raise ToolError(
            "PARAM_INVALID",
            "SUBSCRIPTION_ID must be configured in the tool .env or environment",
        )
    identifiers = {"subscription_id": subscription_id.strip()}

    resource_id = params.get("resource_id")
    if resource_id is not None:
        if not isinstance(resource_id, str):
            raise ToolError("PARAM_INVALID", "params.resource_id must be a string")
        match = re.fullmatch(
            r"/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/"
            r"Microsoft\.Compute/virtualMachines/([^/]+)/?",
            resource_id.strip(),
            re.IGNORECASE,
        )
        if not match:
            raise ToolError(
                "PARAM_INVALID",
                "params.resource_id must identify an Azure virtual machine",
            )
        resource_subscription, resource_group_from_id, vm_name_from_id = match.groups()
        if resource_subscription.casefold() != subscription_id.strip().casefold():
            raise ToolError(
                "PARAM_INVALID",
                "params.resource_id subscription must match SUBSCRIPTION_ID in the tool .env",
            )
        identifiers["resource_group"] = resource_group_from_id
        identifiers["vm_name"] = vm_name_from_id
        requested_vm_name = params.get("vm_name")
        if requested_vm_name is not None and (
            not isinstance(requested_vm_name, str)
            or requested_vm_name.strip().casefold() != vm_name_from_id.casefold()
        ):
            raise ToolError(
                "PARAM_INVALID",
                "params.vm_name must match the VM in params.resource_id",
            )
    else:
        key = "vm_name"
        value = params.get(key)
        if key not in params:
            env_value = os.getenv(key.upper())
            value = env_value if env_value and env_value.strip() else None
        if value is not None:
            if not isinstance(value, str) or not value.strip():
                raise ToolError("PARAM_INVALID", f"params.{key} must be a non-empty string")
            identifiers[key] = value.strip()
        else:
            configured_resource_group = os.getenv("RESOURCE_GROUP")
            if configured_resource_group and configured_resource_group.strip():
                identifiers["resource_group"] = configured_resource_group.strip()

    timeout_s = params.get("timeout_s", DEFAULT_TIMEOUT_S)
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not 1 <= timeout_s <= MAX_TIMEOUT_S
    ):
        raise ToolError("PARAM_INVALID", "timeout_s must be between 1 and 60")

    max_chars = params.get("max_serial_log_chars", DEFAULT_MAX_SERIAL_LOG_CHARS)
    if (
        isinstance(max_chars, bool)
        or not isinstance(max_chars, int)
        or not 1 <= max_chars <= MAX_SERIAL_LOG_CHARS
    ):
        raise ToolError(
            "PARAM_INVALID", "max_serial_log_chars must be between 1 and 100000"
        )
    activity_lookback_hours = params.get(
        "activity_lookback_hours", DEFAULT_ACTIVITY_LOOKBACK_HOURS
    )
    if (
        isinstance(activity_lookback_hours, bool)
        or not isinstance(activity_lookback_hours, int)
        or not 1 <= activity_lookback_hours <= MAX_ACTIVITY_LOOKBACK_HOURS
    ):
        raise ToolError(
            "PARAM_INVALID",
            "activity_lookback_hours must be between 1 and 720",
        )
    return identifiers, float(timeout_s), max_chars, activity_lookback_hours


def _activity_window(
    params: dict[str, Any], lookback_hours: int
) -> tuple[datetime, datetime] | None:
    start_value = params.get("start")
    end_value = params.get("end")
    if start_value is None and end_value is None:
        return None
    if not isinstance(start_value, str) or not isinstance(end_value, str):
        raise ToolError(
            "PARAM_INVALID",
            "params.start and params.end must both be timezone-aware timestamps",
        )

    def parse_timestamp(value: str, name: str) -> datetime:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ToolError(
                "PARAM_INVALID", f"params.{name} must be an ISO 8601 timestamp"
            ) from exc
        if parsed.tzinfo is None:
            raise ToolError(
                "PARAM_INVALID",
                f"params.{name} must include a timezone",
            )
        return parsed.astimezone(timezone.utc)

    start = parse_timestamp(start_value, "start")
    end = parse_timestamp(end_value, "end")
    duration_hours = (end - start).total_seconds() / 3600
    if duration_hours <= 0 or duration_hours > MAX_ACTIVITY_LOOKBACK_HOURS:
        raise ToolError(
            "PARAM_INVALID",
            f"activity log window must be positive and no longer than {MAX_ACTIVITY_LOOKBACK_HOURS} hours",
        )
    return start, end


class AzureClient:
    def __init__(self, timeout_s: float):
        tenant_id = os.getenv("AZURE_TENANT_ID") or os.getenv("TENANT_ID")
        client_id = os.getenv("AZURE_CLIENT_ID") or os.getenv("CLIENT_ID")
        client_secret = os.getenv("AZURE_CLIENT_SECRET") or os.getenv("CLIENT_SECRET")
        if not tenant_id or not client_id or not client_secret:
            raise ToolError(
                "AZURE_CREDENTIALS_MISSING",
                "Set tenant, client, and client-secret variables in the tool .env or environment",
            )
        self.timeout_s = timeout_s
        self.session = requests.Session()
        try:
            response = self.session.post(
                f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "grant_type": "client_credentials",
                    "scope": "https://management.azure.com/.default",
                },
                timeout=timeout_s,
                allow_redirects=False,
            )
        except requests.Timeout as exc:
            self.session.close()
            raise ToolError("AZURE_AUTH_TIMEOUT", "Azure authentication timed out", True) from exc
        except requests.RequestException as exc:
            self.session.close()
            raise ToolError(
                "AZURE_AUTH_CONNECTION_ERROR", "Unable to connect to Azure authentication"
            ) from exc
        if response.is_redirect:
            self.session.close()
            raise ToolError("AZURE_AUTH_FAILED", "Azure authentication returned a redirect")
        if response.status_code >= 400:
            self.session.close()
            raise ToolError(
                "AZURE_AUTH_FAILED",
                f"Azure authentication failed with HTTP {response.status_code}",
            )
        try:
            token_payload = response.json()
        except ValueError as exc:
            self.session.close()
            raise ToolError(
                "AZURE_AUTH_FAILED", "Azure authentication returned invalid JSON"
            ) from exc
        if not isinstance(token_payload, dict):
            self.session.close()
            raise ToolError(
                "AZURE_AUTH_FAILED", "Azure authentication returned an unexpected response"
            )
        access_token = token_payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            self.session.close()
            raise ToolError(
                "AZURE_AUTH_FAILED", "Azure authentication response did not contain a token"
            )
        self.session.headers.update(
            {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
        )

    def close(self) -> None:
        self.session.close()

    def request_json(
        self, method: str, url: str, *, params: dict[str, str] | None = None
    ) -> dict[str, Any]:
        try:
            response = self.session.request(
                method,
                url,
                params=params,
                timeout=self.timeout_s,
                allow_redirects=False,
            )
        except requests.Timeout as exc:
            raise ToolError("AZURE_TIMEOUT", "Azure REST request timed out", True) from exc
        except requests.RequestException as exc:
            raise ToolError(
                "AZURE_CONNECTION_ERROR", "Unable to connect to Azure REST API", True
            ) from exc

        if response.is_redirect:
            raise ToolError("AZURE_REDIRECT_REJECTED", "Azure REST API returned a redirect")
        if response.status_code in (401, 403):
            raise ToolError(
                "AZURE_AUTHORIZATION_FAILED",
                "Azure rejected the credentials or the identity lacks required permissions",
            )
        if response.status_code == 404:
            raise ToolError("AZURE_RESOURCE_NOT_FOUND", "Azure VM resource was not found")
        if response.status_code >= 500:
            raise ToolError(
                "AZURE_SERVER_ERROR",
                f"Azure REST API returned HTTP {response.status_code}",
                True,
            )
        if response.status_code >= 400:
            raise ToolError(
                "AZURE_REQUEST_FAILED",
                f"Azure REST API returned HTTP {response.status_code}",
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise ToolError("AZURE_INVALID_RESPONSE", "Azure returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise ToolError("AZURE_INVALID_RESPONSE", "Azure returned an unexpected JSON shape")
        return payload

    def list_vms(self, subscription_id: str, resource_group: str | None) -> list[dict[str, Any]]:
        from urllib.parse import quote

        subscription = quote(subscription_id, safe="")
        if resource_group:
            group = quote(resource_group, safe="")
            path = (
                f"/subscriptions/{subscription}/resourceGroups/{group}"
                "/providers/Microsoft.Compute/virtualMachines"
            )
        else:
            path = (
                f"/subscriptions/{subscription}/providers/Microsoft.Compute/virtualMachines"
            )
        url = f"{ARM_BASE_URL}{path}"
        query = {"api-version": COMPUTE_API_VERSION}
        vms: list[dict[str, Any]] = []
        while url:
            page = self.request_json("GET", url, params=query)
            query = None
            values = page.get("value")
            if not isinstance(values, list):
                raise ToolError(
                    "AZURE_INVALID_RESPONSE", "Azure VM list response did not contain a value array"
                )
            if any(not isinstance(vm, dict) for vm in values):
                raise ToolError(
                    "AZURE_INVALID_RESPONSE", "Azure VM list contained an invalid VM entry"
                )
            vms.extend(values)
            next_link = page.get("nextLink")
            if not next_link:
                break
            url = _validate_continuation_url(next_link)
        return vms

    def list_activity_events(
        self,
        subscription_id: str,
        resource_id: str,
        start_time: str,
        end_time: str,
    ) -> list[dict[str, Any]]:
        from urllib.parse import quote

        subscription = quote(subscription_id, safe="")
        url = (
            f"{ARM_BASE_URL}/subscriptions/{subscription}/providers/"
            "microsoft.insights/eventtypes/management/values"
        )
        escaped_resource_id = resource_id.replace("'", "''")
        query: dict[str, str] | None = {
            "api-version": ACTIVITY_LOG_API_VERSION,
            "$filter": (
                f"eventTimestamp ge '{start_time}' and "
                f"eventTimestamp le '{end_time}' and "
                f"resourceUri eq '{escaped_resource_id}'"
            ),
        }
        events: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        while url:
            if url in seen_urls:
                raise ToolError(
                    "AZURE_INVALID_RESPONSE",
                    "Azure returned a repeated Activity Log continuation URL",
                )
            seen_urls.add(url)
            page = self.request_json("GET", url, params=query)
            query = None
            values = page.get("value")
            if not isinstance(values, list) or any(
                not isinstance(item, dict) for item in values
            ):
                raise ToolError(
                    "AZURE_INVALID_RESPONSE",
                    "Azure Activity Log response did not contain a valid value array",
                )
            events.extend(values)
            next_link = page.get("nextLink")
            if not next_link:
                break
            url = _validate_continuation_url(next_link)
        return events

    def get_serial_log(self, sas_url: str) -> str:
        _validate_boot_diagnostics_url(sas_url)
        try:
            response = requests.get(
                sas_url,
                timeout=self.timeout_s,
                allow_redirects=False,
            )
        except requests.Timeout as exc:
            raise ToolError("SERIAL_LOG_TIMEOUT", "Serial-log download timed out", True) from exc
        except requests.RequestException as exc:
            raise ToolError(
                "SERIAL_LOG_CONNECTION_ERROR", "Unable to download serial log", True
            ) from exc
        if response.is_redirect:
            raise ToolError("SERIAL_LOG_REDIRECT_REJECTED", "Serial-log URL redirected")
        if response.status_code >= 400:
            raise ToolError(
                "SERIAL_LOG_DOWNLOAD_FAILED",
                f"Serial-log download returned HTTP {response.status_code}",
                response.status_code >= 500,
            )
        return response.text

    def get_boot_screenshot(self, sas_url: str) -> tuple[bytes, str]:
        _validate_boot_diagnostics_url(sas_url)
        try:
            response = requests.get(
                sas_url,
                timeout=self.timeout_s,
                allow_redirects=False,
                stream=True,
            )
        except requests.Timeout as exc:
            raise ToolError(
                "BOOT_SCREENSHOT_TIMEOUT",
                "Boot screenshot download timed out",
                True,
            ) from exc
        except requests.RequestException as exc:
            raise ToolError(
                "BOOT_SCREENSHOT_CONNECTION_ERROR",
                "Unable to download Boot Diagnostics screenshot",
                True,
            ) from exc

        try:
            if response.is_redirect:
                raise ToolError(
                    "BOOT_SCREENSHOT_REDIRECT_REJECTED",
                    "Boot screenshot URL redirected",
                )
            if response.status_code >= 400:
                raise ToolError(
                    "BOOT_SCREENSHOT_DOWNLOAD_FAILED",
                    f"Boot screenshot download returned HTTP {response.status_code}",
                    response.status_code >= 500,
                )
            content_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower()
            if content_type not in {"image/png", "image/jpeg"}:
                raise ToolError(
                    "BOOT_SCREENSHOT_INVALID_RESPONSE",
                    "Boot Diagnostics screenshot was not a PNG or JPEG image",
                )
            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    if int(content_length) > MAX_BOOT_SCREENSHOT_BYTES:
                        raise ToolError(
                            "BOOT_SCREENSHOT_TOO_LARGE",
                            "Boot Diagnostics screenshot exceeds the 5 MiB limit",
                        )
                except ValueError:
                    pass

            chunks: list[bytes] = []
            total_bytes = 0
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > MAX_BOOT_SCREENSHOT_BYTES:
                    raise ToolError(
                        "BOOT_SCREENSHOT_TOO_LARGE",
                        "Boot Diagnostics screenshot exceeds the 5 MiB limit",
                    )
                chunks.append(chunk)
            if not chunks:
                raise ToolError(
                    "BOOT_SCREENSHOT_EMPTY",
                    "Boot Diagnostics screenshot was empty",
                )
            return b"".join(chunks), content_type
        finally:
            response.close()


def _vm_path(identifiers: dict[str, str]) -> str:
    from urllib.parse import quote

    subscription = quote(identifiers["subscription_id"], safe="")
    resource_group = quote(identifiers["resource_group"], safe="")
    vm_name = quote(identifiers["vm_name"], safe="")
    return (
        f"/subscriptions/{subscription}/resourceGroups/{resource_group}"
        f"/providers/Microsoft.Compute/virtualMachines/{vm_name}"
    )


def _vm_identifiers(vm: dict[str, Any], subscription_id: str) -> dict[str, str]:
    resource_id = vm.get("id")
    if not isinstance(resource_id, str):
        raise ToolError("AZURE_INVALID_RESPONSE", "Azure VM entry did not include a resource ID")
    match = re.fullmatch(
        r"/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/"
        r"Microsoft\.Compute/virtualMachines/([^/]+)/?",
        resource_id,
        re.IGNORECASE,
    )
    if not match or match.group(1).lower() != subscription_id.lower():
        raise ToolError("AZURE_INVALID_RESPONSE", "Azure returned an invalid VM resource ID")
    return {
        "subscription_id": subscription_id,
        "resource_group": match.group(2),
        "vm_name": match.group(3),
    }


def _status_items(instance_view: dict[str, Any]) -> list[dict[str, Any]]:
    statuses = instance_view.get("statuses")
    if not isinstance(statuses, list):
        return []
    return [
        {
            "code": item.get("code"),
            "level": item.get("level"),
            "display_status": item.get("displayStatus"),
        }
        for item in statuses
        if isinstance(item, dict)
    ]


def _vm_agent_details(instance_view: dict[str, Any]) -> dict[str, Any]:
    vm_agent = instance_view.get("vmAgent")
    if not isinstance(vm_agent, dict):
        return {
            "status": "UNKNOWN",
            "version": None,
            "statuses": [],
        }

    statuses = _status_items({"statuses": vm_agent.get("statuses")})
    state = next(
        (
            item.get("display_status")
            for item in statuses
            if isinstance(item.get("display_status"), str)
            and item["display_status"].strip()
        ),
        None,
    )
    if state is None:
        state = next(
            (
                item["code"].split("/", 1)[1]
                for item in statuses
                if isinstance(item.get("code"), str)
                and "/" in item["code"]
            ),
            "UNKNOWN",
        )
    return {
        "status": state,
        "version": vm_agent.get("vmAgentVersion"),
        "statuses": statuses,
    }


def _resource_health_details(response: dict[str, Any]) -> dict[str, Any]:
    properties = response.get("properties")
    if not isinstance(properties, dict):
        raise ToolError(
            "AZURE_INVALID_RESPONSE",
            "Azure Resource Health response did not contain properties",
        )
    actions = properties.get("recommendedActions")
    return {
        "status": "COLLECTED",
        "availability_state": properties.get("availabilityState"),
        "health_cause": properties.get("reasonType"),
        "summary": properties.get("summary"),
        "detailed_status": properties.get("detailedStatus"),
        "reported_time": properties.get("reportedTime"),
        "reason_chronicity": properties.get("reasonChronicity"),
        "recommended_actions": actions if isinstance(actions, list) else [],
        "error": None,
    }


def _localized_value(value: Any) -> Any:
    if isinstance(value, dict):
        return value.get("value") or value.get("localizedValue")
    return value


def _activity_event_items(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items = []
    for event in events:
        category = _localized_value(event.get("category"))
        event_name = _localized_value(event.get("eventName"))
        operation = _localized_value(event.get("operationName"))
        status = _localized_value(event.get("status"))
        sub_status = _localized_value(event.get("subStatus"))
        search_text = " ".join(
            str(value)
            for value in (category, event_name, operation)
            if isinstance(value, str)
        )
        items.append(
            {
                "event_timestamp": event.get("eventTimestamp"),
                "submission_timestamp": event.get("submissionTimestamp"),
                "caller": event.get("caller"),
                "event_name": event_name,
                "category": category,
                "operation_name": operation,
                "status": status,
                "sub_status": sub_status,
                "resource_id": event.get("resourceId"),
                "correlation_id": event.get("correlationId"),
                "is_platform_event": (
                    isinstance(category, str)
                    and category.casefold() in {"servicehealth", "resourcehealth"}
                )
                or "platform" in search_text.casefold(),
            }
        )
    return items


def _power_state(statuses: list[dict[str, Any]]) -> tuple[str, str | None]:
    for status in statuses:
        code = status.get("code")
        if not isinstance(code, str) or not code.lower().startswith("powerstate/"):
            continue
        raw_state = code.split("/", 1)[1]
        normalized = raw_state.lower()
        if normalized == "running":
            return "Running", raw_state
        if normalized in {"stopped", "deallocated"}:
            return "Stopped", raw_state
        if normalized in {"starting", "stopping", "deallocating"}:
            return raw_state.capitalize(), raw_state
        return "Unknown", raw_state
    return "Unknown", None


def _console_diagnosis(text: str) -> dict[str, Any]:
    lowered = text.lower()
    detected = {
        key: any(signature in lowered for signature in signatures)
        for key, signatures in CONSOLE_SIGNATURES.items()
    }
    if detected["boot_failed"]:
        state = "BOOT_FAILED"
    elif detected["crashed"]:
        state = "CRASHED"
    elif detected["hung"]:
        state = "HUNG"
    else:
        state = "NO_FAILURE_DETECTED" if text.strip() else "UNKNOWN"
    return {
        "server_state": state,
        "hung": detected["hung"],
        "crashed": detected["crashed"],
        "boot_failed": detected["boot_failed"],
    }


def _response(
    started: float,
    status: str,
    summary: str,
    *,
    operation: str = "physical_checks",
    system_status: dict[str, Any] | None = None,
    serial_console: dict[str, Any] | None = None,
    resource_health: dict[str, Any] | None = None,
    activity_log: dict[str, Any] | None = None,
    boot_diagnostics: dict[str, Any] | None = None,
    server_state: str = "UNKNOWN",
    refs: list[str] | None = None,
    error: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "collector": TOOL_NAME,
        "operation": operation,
        "status": status,
        "summary": summary,
        "system_status": system_status
        or {
            "power_state": "Unknown",
            "raw_power_state": None,
            "provisioning_state": None,
            "statuses": [],
            "vm_agent": {"status": "UNKNOWN", "version": None, "statuses": []},
            "error": error,
        },
        "serial_console": serial_console
        or {
            "status": "UNAVAILABLE",
            "captured": False,
            "server_state": "UNKNOWN",
            "hung": False,
            "crashed": False,
            "boot_failed": False,
            "truncated": False,
            "text": "",
            "error": error,
        },
        "resource_health": resource_health
        or {
            "status": "UNAVAILABLE",
            "availability_state": None,
            "health_cause": None,
            "summary": None,
            "detailed_status": None,
            "reported_time": None,
            "reason_chronicity": None,
            "recommended_actions": [],
            "error": error,
        },
        "activity_log": activity_log
        or {
            "status": "UNAVAILABLE",
            "lookback_hours": None,
            "window_start_utc": None,
            "window_end_utc": None,
            "events": [],
            "error": error,
        },
        "boot_diagnostics": boot_diagnostics
        or {
            "status": "UNAVAILABLE",
            "screenshot": {
                "status": "UNAVAILABLE",
                "captured": False,
                "content_type": None,
                "size_bytes": 0,
                "encoding": "base64",
                "data": None,
                "error": error,
            },
        },
        "server_state": server_state,
        "refs": refs or [],
        "duration_ms": round((time.monotonic() - started) * 1000),
        "error": error,
    }


def _combined_error(errors: list[dict[str, Any]]) -> dict[str, Any] | None:
    if len(errors) == 1:
        return errors[0]
    if errors:
        return {
            "code": "AZURE_PARTIAL_DATA",
            "message": "One or more Azure diagnostic sources could not be fully collected",
            "retryable": any(error.get("retryable", False) for error in errors),
            "details": errors,
        }
    return None


def _check_vm_operation(
    client: AzureClient,
    identifiers: dict[str, str],
    operation: str,
    max_chars: int,
    activity_lookback_hours: int,
    activity_window: tuple[datetime, datetime] | None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "name": identifiers["vm_name"],
        "resource_group": identifiers["resource_group"],
        "status": "FAILED",
        "system_status": {
            "power_state": "Unknown",
            "raw_power_state": None,
            "provisioning_state": None,
            "statuses": [],
            "vm_agent": {"status": "UNKNOWN", "version": None, "statuses": []},
            "error": None,
        },
        "serial_console": {
            "status": "NOT_REQUESTED",
            "captured": False,
            "server_state": "UNKNOWN",
            "hung": False,
            "crashed": False,
            "boot_failed": False,
            "truncated": False,
            "text": "",
            "error": None,
        },
        "resource_health": {
            "status": "NOT_REQUESTED",
            "availability_state": None,
            "health_cause": None,
            "summary": None,
            "detailed_status": None,
            "reported_time": None,
            "reason_chronicity": None,
            "recommended_actions": [],
            "error": None,
        },
        "activity_log": {
            "status": "NOT_REQUESTED",
            "lookback_hours": None,
            "window_start_utc": None,
            "window_end_utc": None,
            "events": [],
            "error": None,
        },
        "boot_diagnostics": {
            "status": "NOT_REQUESTED",
            "screenshot": {
                "status": "NOT_REQUESTED",
                "captured": False,
                "content_type": None,
                "size_bytes": 0,
                "encoding": "base64",
                "data": None,
                "error": None,
            },
        },
        "server_state": "UNKNOWN",
        "error": None,
    }
    errors: list[dict[str, Any]] = []
    collected: list[bool] = []
    vm_url = f"{ARM_BASE_URL}{_vm_path(identifiers)}"

    if operation == "vm_status":
        try:
            instance_view = client.request_json(
                "GET",
                f"{vm_url}/instanceView",
                params={"api-version": COMPUTE_API_VERSION},
            )
            statuses = _status_items(instance_view)
            power_state, raw_power_state = _power_state(statuses)
            provisioning_state = next(
                (
                    item.get("code").split("/", 1)[1]
                    for item in statuses
                    if isinstance(item.get("code"), str)
                    and item["code"].lower().startswith("provisioningstate/")
                ),
                None,
            )
            result["system_status"] = {
                "power_state": power_state,
                "raw_power_state": raw_power_state,
                "provisioning_state": provisioning_state,
                "statuses": statuses,
                "vm_agent": _vm_agent_details(instance_view),
                "error": None,
            }
            collected.append(True)
        except ToolError as exc:
            error = exc.to_dict()
            result["system_status"]["error"] = error
            errors.append(error)
            collected.append(False)

        resource_health_url = (
            f"{vm_url}/providers/Microsoft.ResourceHealth/"
            "availabilityStatuses/current"
        )
        try:
            health_response = client.request_json(
                "GET",
                resource_health_url,
                params={"api-version": RESOURCE_HEALTH_API_VERSION},
            )
            result["resource_health"] = _resource_health_details(health_response)
            result["resource_health"]["status"] = "COLLECTED"
            collected.append(True)
        except ToolError as exc:
            error = exc.to_dict()
            result["resource_health"]["status"] = "UNAVAILABLE"
            result["resource_health"]["error"] = error
            errors.append(error)
            collected.append(False)

    elif operation == "activity_log":
        if activity_window is None:
            window_end = datetime.now(timezone.utc)
            window_start = window_end - timedelta(hours=activity_lookback_hours)
            lookback_hours: int | None = activity_lookback_hours
        else:
            window_start, window_end = activity_window
            lookback_hours = None
        start_text = window_start.isoformat(timespec="seconds").replace("+00:00", "Z")
        end_text = window_end.isoformat(timespec="seconds").replace("+00:00", "Z")
        result["activity_log"].update(
            {
                "status": "UNAVAILABLE",
                "lookback_hours": lookback_hours,
                "window_start_utc": start_text,
                "window_end_utc": end_text,
            }
        )
        try:
            events = client.list_activity_events(
                identifiers["subscription_id"],
                _vm_path(identifiers),
                start_text,
                end_text,
            )
            result["activity_log"]["events"] = _activity_event_items(events)
            result["activity_log"]["status"] = "COLLECTED" if events else "EMPTY"
            collected.append(True)
        except ToolError as exc:
            error = exc.to_dict()
            result["activity_log"]["error"] = error
            errors.append(error)
            collected.append(False)

    elif operation == "console_capture_text":
        try:
            boot_data = client.request_json(
                "POST",
                f"{vm_url}/retrieveBootDiagnosticsData",
                params={"api-version": COMPUTE_API_VERSION},
            )
        except ToolError as exc:
            error = exc.to_dict()
            result["serial_console"]["error"] = error
            result["boot_diagnostics"]["status"] = "UNAVAILABLE"
            errors.append(error)
            collected.append(False)
        else:
            result["boot_diagnostics"]["status"] = "COLLECTED"
            serial_log_url = boot_data.get("serialConsoleLogBlobUri")
            try:
                if not isinstance(serial_log_url, str) or not serial_log_url:
                    raise ToolError(
                        "BOOT_DIAGNOSTICS_UNAVAILABLE",
                        "Azure did not return a serial-log URL; check that Boot Diagnostics is enabled",
                    )
                text = client.get_serial_log(serial_log_url)
                diagnosis = _console_diagnosis(text)
                truncated = len(text) > max_chars
                if truncated:
                    text = text[-max_chars:]
                captured = bool(text.strip())
                result["serial_console"] = {
                    "status": "COLLECTED" if captured else "EMPTY",
                    "captured": captured,
                    **diagnosis,
                    "truncated": truncated,
                    "text": text,
                    "error": None,
                }
                result["server_state"] = diagnosis["server_state"]
                if not captured:
                    raise ToolError(
                        "SERIAL_LOG_EMPTY",
                        "Boot Diagnostics serial log was empty",
                    )
                collected.append(True)
            except ToolError as exc:
                error = exc.to_dict()
                result["serial_console"]["status"] = (
                    "EMPTY" if exc.code == "SERIAL_LOG_EMPTY" else "UNAVAILABLE"
                )
                result["serial_console"]["error"] = error
                errors.append(error)
                collected.append(False)

            screenshot_url = boot_data.get("consoleScreenshotBlobUri")
            try:
                if not isinstance(screenshot_url, str) or not screenshot_url:
                    raise ToolError(
                        "BOOT_SCREENSHOT_UNAVAILABLE",
                        "Azure did not return a Boot Diagnostics screenshot URL",
                    )
                screenshot_bytes, content_type = client.get_boot_screenshot(
                    screenshot_url
                )
                result["boot_diagnostics"]["screenshot"] = {
                    "status": "COLLECTED",
                    "captured": True,
                    "content_type": content_type,
                    "size_bytes": len(screenshot_bytes),
                    "encoding": "base64",
                    "data": base64.b64encode(screenshot_bytes).decode("ascii"),
                    "error": None,
                }
            except ToolError as exc:
                error = exc.to_dict()
                result["boot_diagnostics"]["screenshot"]["status"] = "UNAVAILABLE"
                result["boot_diagnostics"]["screenshot"]["error"] = error
                result["boot_diagnostics"]["status"] = "PARTIAL"

    result["status"] = (
        "COLLECTED"
        if collected and all(collected)
        else "PARTIAL"
        if any(collected)
        else "FAILED"
    )
    result["error"] = _combined_error(errors)
    return result


def _check_vm(
    client: AzureClient,
    identifiers: dict[str, str],
    max_chars: int,
    activity_lookback_hours: int,
) -> dict[str, Any]:
    vm_url = f"{ARM_BASE_URL}{_vm_path(identifiers)}"
    window_end = datetime.now(timezone.utc)
    window_start = window_end - timedelta(hours=activity_lookback_hours)
    window_end_text = window_end.isoformat(timespec="seconds").replace("+00:00", "Z")
    window_start_text = window_start.isoformat(timespec="seconds").replace("+00:00", "Z")
    errors: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        "name": identifiers["vm_name"],
        "resource_group": identifiers["resource_group"],
        "status": "PARTIAL",
        "system_status": {
            "power_state": "Unknown",
            "raw_power_state": None,
            "provisioning_state": None,
            "statuses": [],
            "vm_agent": {"status": "UNKNOWN", "version": None, "statuses": []},
            "error": None,
        },
        "serial_console": {
            "status": "UNAVAILABLE",
            "captured": False,
            "server_state": "UNKNOWN",
            "hung": False,
            "crashed": False,
            "boot_failed": False,
            "truncated": False,
            "text": "",
            "error": None,
        },
        "resource_health": {
            "status": "UNAVAILABLE",
            "availability_state": None,
            "health_cause": None,
            "summary": None,
            "detailed_status": None,
            "reported_time": None,
            "reason_chronicity": None,
            "recommended_actions": [],
            "error": None,
        },
        "activity_log": {
            "status": "UNAVAILABLE",
            "lookback_hours": activity_lookback_hours,
            "window_start_utc": window_start_text,
            "window_end_utc": window_end_text,
            "events": [],
            "error": None,
        },
        "boot_diagnostics": {
            "status": "UNAVAILABLE",
            "screenshot": {
                "status": "UNAVAILABLE",
                "captured": False,
                "content_type": None,
                "size_bytes": 0,
                "encoding": "base64",
                "data": None,
                "error": None,
            },
        },
        "server_state": "UNKNOWN",
        "error": None,
    }
    instance_view_collected = False
    try:
        instance_view = client.request_json(
            "GET",
            f"{vm_url}/instanceView",
            params={"api-version": COMPUTE_API_VERSION},
        )
        statuses = _status_items(instance_view)
        power_state, raw_power_state = _power_state(statuses)
        provisioning_state = next(
            (
                item.get("code").split("/", 1)[1]
                for item in statuses
                if isinstance(item.get("code"), str)
                and item["code"].lower().startswith("provisioningstate/")
            ),
            None,
        )
        result["system_status"] = {
            "power_state": power_state,
            "raw_power_state": raw_power_state,
            "provisioning_state": provisioning_state,
            "statuses": statuses,
            "vm_agent": _vm_agent_details(instance_view),
            "error": None,
        }
        instance_view_collected = True
    except ToolError as exc:
        error = exc.to_dict()
        result["system_status"]["error"] = error
        errors.append(error)

    resource_health_url = (
        f"{vm_url}/providers/Microsoft.ResourceHealth/"
        "availabilityStatuses/current"
    )
    try:
        health_response = client.request_json(
            "GET",
            resource_health_url,
            params={"api-version": RESOURCE_HEALTH_API_VERSION},
        )
        result["resource_health"] = _resource_health_details(health_response)
        resource_health_collected = True
    except ToolError as exc:
        error = exc.to_dict()
        result["resource_health"]["error"] = error
        errors.append(error)
        resource_health_collected = False

    try:
        events = client.list_activity_events(
            identifiers["subscription_id"],
            _vm_path(identifiers),
            window_start_text,
            window_end_text,
        )
        result["activity_log"]["events"] = _activity_event_items(events)
        result["activity_log"]["status"] = "COLLECTED" if events else "EMPTY"
        activity_log_collected = True
    except ToolError as exc:
        error = exc.to_dict()
        result["activity_log"]["error"] = error
        errors.append(error)
        activity_log_collected = False

    try:
        boot_data = client.request_json(
            "POST",
            f"{vm_url}/retrieveBootDiagnosticsData",
            params={"api-version": COMPUTE_API_VERSION},
        )
    except ToolError as exc:
        error = exc.to_dict()
        result["serial_console"]["error"] = error
        result["boot_diagnostics"]["screenshot"]["error"] = error
        errors.append(error)
        serial_log_collected = False
        screenshot_collected = False
    else:
        serial_log_collected = False
        screenshot_collected = False
        result["boot_diagnostics"]["status"] = "PARTIAL"

        serial_log_url = boot_data.get("serialConsoleLogBlobUri")
        if isinstance(serial_log_url, str) and serial_log_url:
            try:
                text = client.get_serial_log(serial_log_url)
                diagnosis = _console_diagnosis(text)
                truncated = len(text) > max_chars
                if truncated:
                    text = text[-max_chars:]
                result["serial_console"] = {
                    "status": "COLLECTED" if text.strip() else "EMPTY",
                    "captured": bool(text.strip()),
                    **diagnosis,
                    "truncated": truncated,
                    "text": text,
                    "error": None,
                }
                result["server_state"] = diagnosis["server_state"]
                serial_log_collected = bool(text.strip())
                if not text.strip():
                    empty_error = ToolError(
                        "SERIAL_LOG_EMPTY", "Boot Diagnostics serial log was empty"
                    ).to_dict()
                    result["serial_console"]["error"] = empty_error
                    errors.append(empty_error)
            except ToolError as exc:
                error = exc.to_dict()
                result["serial_console"]["error"] = error
                errors.append(error)
        else:
            missing_log_error = ToolError(
                "BOOT_DIAGNOSTICS_UNAVAILABLE",
                "Azure did not return a serial-log URL; check that Boot Diagnostics is enabled",
            ).to_dict()
            result["serial_console"]["error"] = missing_log_error
            errors.append(missing_log_error)

        screenshot_url = boot_data.get("consoleScreenshotBlobUri")
        if isinstance(screenshot_url, str) and screenshot_url:
            try:
                screenshot_bytes, content_type = client.get_boot_screenshot(
                    screenshot_url
                )
                result["boot_diagnostics"]["screenshot"] = {
                    "status": "COLLECTED",
                    "captured": True,
                    "content_type": content_type,
                    "size_bytes": len(screenshot_bytes),
                    "encoding": "base64",
                    "data": base64.b64encode(screenshot_bytes).decode("ascii"),
                    "error": None,
                }
                result["boot_diagnostics"]["status"] = "COLLECTED"
                screenshot_collected = True
            except ToolError as exc:
                error = exc.to_dict()
                result["boot_diagnostics"]["screenshot"]["error"] = error
        else:
            missing_screenshot_error = ToolError(
                "BOOT_SCREENSHOT_UNAVAILABLE",
                "Azure did not return a Boot Diagnostics screenshot URL",
            ).to_dict()
            result["boot_diagnostics"]["screenshot"]["error"] = (
                missing_screenshot_error
            )

    all_collected = (
        instance_view_collected
        and resource_health_collected
        and activity_log_collected
        and serial_log_collected
    )
    any_collected = (
        instance_view_collected
        or resource_health_collected
        or activity_log_collected
        or serial_log_collected
        or screenshot_collected
    )
    result["status"] = (
        "COLLECTED" if all_collected else "PARTIAL" if any_collected else "FAILED"
    )
    if len(errors) == 1:
        result["error"] = errors[0]
    elif errors:
        result["error"] = {
            "code": "AZURE_PARTIAL_DATA",
            "message": "One or more Azure diagnostic sources could not be fully collected",
            "retryable": any(error.get("retryable", False) for error in errors),
            "details": errors,
        }
    return result


def _aggregate_response(
    started: float,
    vms: list[dict[str, Any]],
    refs: list[str],
    operation: str = "physical_checks",
) -> dict[str, Any]:
    if not vms:
        status = "EMPTY"
        summary = "No Azure VMs found in the requested scope"
    else:
        failures = sum(vm["status"] != "COLLECTED" for vm in vms)
        status = (
            "COLLECTED"
            if failures == 0
            else "FAILED"
            if failures == len(vms) and all(vm["status"] == "FAILED" for vm in vms)
            else "PARTIAL"
        )
        operation_label = (
            "physical checks" if operation == "physical_checks" else operation
        )
        summary = (
            f"Collected {operation_label} for {len(vms) - failures}/{len(vms)} Azure VM(s)"
        )
    return {
        "collector": TOOL_NAME,
        "operation": operation,
        "status": status,
        "summary": summary,
        "vm_count": len(vms),
        "vms": vms,
        "refs": refs,
        "duration_ms": round((time.monotonic() - started) * 1000),
        "error": None,
    }


def run_operation(operation: Any, params: Any) -> dict[str, Any]:
    started = time.monotonic()
    operation_name = operation if isinstance(operation, str) else "unknown"
    if operation_name not in SUPPORTED_OPERATIONS:
        return _response(
            started,
            "FAILED",
            "Unsupported Azure VM operation",
            operation=operation_name,
            error={
                "code": "OPERATION_NOT_SUPPORTED",
                "message": (
                    "Supported operations: vm_status, console_capture_text, "
                    "activity_log; physical_checks remains available as a legacy combined operation"
                ),
                "retryable": False,
            },
        )

    try:
        identifiers, timeout_s, max_chars, activity_lookback_hours = _validate_params(
            params
        )
        activity_window = (
            _activity_window(params, activity_lookback_hours)
            if operation_name == "activity_log"
            else None
        )
        client = AzureClient(timeout_s)
    except ToolError as exc:
        return _response(
            started,
            "FAILED",
            exc.message,
            error=exc.to_dict(),
        )

    try:
        if "vm_name" in identifiers:
            if "resource_group" not in identifiers:
                inventory = client.list_vms(identifiers["subscription_id"], None)
                requested_name = identifiers["vm_name"]
                matches = [
                    vm for vm in inventory
                    if isinstance(vm.get("name"), str)
                    and vm["name"].casefold() == requested_name.casefold()
                ]
                if not matches:
                    raise ToolError(
                        "AZURE_RESOURCE_NOT_FOUND",
                        f"Azure VM '{requested_name}' was not found in the configured subscription",
                    )
                if len(matches) > 1:
                    raise ToolError(
                        "AZURE_VM_AMBIGUOUS",
                        f"Multiple Azure VMs named '{requested_name}' were found; provide params.resource_id",
                    )
                vm = matches[0]
                vm_identifiers = _vm_identifiers(vm, identifiers["subscription_id"])
                if vm_identifiers["vm_name"].casefold() != requested_name.casefold():
                    raise ToolError(
                        "AZURE_INVALID_RESPONSE",
                        "Azure VM list name did not match the VM resource ID",
                    )
                identifiers = vm_identifiers
                vms = [{"id": vm["id"], **vm_identifiers}]
            else:
                vm_identifiers = identifiers
                vms = [{"id": _vm_path(vm_identifiers), **vm_identifiers}]
        else:
            inventory = client.list_vms(
                identifiers["subscription_id"], identifiers.get("resource_group")
            )
            vms = []
            for vm in inventory:
                vm_identifiers = _vm_identifiers(vm, identifiers["subscription_id"])
                vms.append({"id": vm["id"], **vm_identifiers})
    except ToolError as exc:
        client.close()
        return _response(
            started,
            "FAILED",
            exc.message,
            refs=[],
            error=exc.to_dict(),
        )

    try:
        results = []
        for vm in vms:
            if operation_name == "physical_checks":
                result = _check_vm(
                    client,
                    vm,
                    max_chars,
                    activity_lookback_hours,
                )
            else:
                result = _check_vm_operation(
                    client,
                    vm,
                    operation_name,
                    max_chars,
                    activity_lookback_hours,
                    activity_window,
                )
            results.append(result)
        if "vm_name" in identifiers:
            vm_result = results[0]
            vm_url = f"{ARM_BASE_URL}{_vm_path(identifiers)}"
            refs_by_operation = {
                "vm_status": [
                    f"{vm_url}/instanceView",
                    f"{vm_url}/providers/Microsoft.ResourceHealth/"
                    f"availabilityStatuses/current?api-version={RESOURCE_HEALTH_API_VERSION}",
                ],
                "console_capture_text": [
                    "Azure Boot Diagnostics serialConsoleLogBlobUri "
                    "and consoleScreenshotBlobUri",
                ],
                "activity_log": [
                    f"{ARM_BASE_URL}/subscriptions/{identifiers['subscription_id']}/"
                    "providers/microsoft.insights/eventtypes/management/values",
                ],
                "physical_checks": [
                    f"{vm_url}/instanceView",
                    f"{vm_url}/providers/Microsoft.ResourceHealth/"
                    f"availabilityStatuses/current?api-version={RESOURCE_HEALTH_API_VERSION}",
                    f"{ARM_BASE_URL}/subscriptions/{identifiers['subscription_id']}/"
                    "providers/microsoft.insights/eventtypes/management/values",
                    "Azure Boot Diagnostics serialConsoleLogBlobUri and consoleScreenshotBlobUri",
                ],
            }
            refs = refs_by_operation[operation_name]
            if operation_name == "vm_status":
                summary = (
                    f"Azure VM power state: "
                    f"{vm_result['system_status']['power_state'].lower()}; "
                    "Resource Health status: "
                    f"{vm_result['resource_health']['status'].lower()}"
                )
            elif operation_name == "activity_log":
                summary = (
                    f"Azure Activity Log status: "
                    f"{vm_result['activity_log']['status'].lower()}; "
                    "events: "
                    f"{len(vm_result['activity_log']['events'])} event(s)"
                )
            elif operation_name == "console_capture_text":
                summary = (
                    "Azure serial-console status: "
                    f"{vm_result['serial_console']['status'].lower()}"
                )
            else:
                summary = (
                    f"Azure VM is {vm_result['system_status']['power_state'].lower()}; "
                    "serial-console status: "
                    f"{vm_result['serial_console']['status'].lower()}"
                )
            return _response(
                started,
                vm_result["status"],
                summary,
                operation=operation_name,
                system_status=vm_result["system_status"],
                serial_console=vm_result["serial_console"],
                resource_health=vm_result["resource_health"],
                activity_log=vm_result["activity_log"],
                boot_diagnostics=vm_result["boot_diagnostics"],
                server_state=vm_result["server_state"],
                refs=refs,
                error=vm_result["error"],
            )
        return _aggregate_response(
            started,
            results,
            [
                "Azure Compute VM list and instanceView REST APIs",
                "Azure Resource Health availabilityStatuses API",
                "Azure Monitor Activity Log API",
                "Azure Boot Diagnostics serial log and screenshot",
            ],
            operation=operation_name,
        )
    finally:
        client.close()


@app.post("/")
async def tool(payload: dict[str, Any]) -> dict[str, Any]:
    """Run an Azure VM status, console, Activity Log, or combined physical check."""
    return run_operation(payload.get("operation"), payload.get("params", {}))


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "Healthy"}


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    uvicorn.run(app, host=host, port=port)
