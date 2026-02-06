from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

FAILED_LOGON_EVENT_ID = 4625
SUCCESSFUL_LOGON_EVENT_ID = 4624
PRIVILEGED_LOGON_EVENT_ID = 4672
LOG_CLEARED_EVENT_ID = 1102
AUDIT_POLICY_CHANGE_EVENT_ID = 4719
ACCOUNT_LOCKOUT_EVENT_ID = 4740
PROCESS_CREATION_EVENT_ID = 4688
SCHEDULED_TASK_CREATED_EVENT_ID = 4698
SERVICE_INSTALL_EVENT_ID = 7045
USER_CREATED_EVENT_ID = 4720
ADMIN_GROUP_ADD_EVENT_IDS = {4728, 4732}
LOGOFF_EVENT_ID = 4634
EXPLICIT_CREDENTIALS_LOGON_EVENT_ID = 4648
KERBEROS_TGT_REQUEST_EVENT_ID = 4768
KERBEROS_TGS_REQUEST_EVENT_ID = 4769
KERBEROS_PREAUTH_FAILURE_EVENT_ID = 4771
NTLM_AUTH_FAILURE_EVENT_ID = 4776
ACCOUNT_ENABLED_EVENT_ID = 4722
ACCOUNT_PASSWORD_CHANGE_EVENT_ID = 4723
ACCOUNT_PASSWORD_RESET_EVENT_ID = 4724
ACCOUNT_DISABLED_EVENT_ID = 4725
ACCOUNT_CHANGED_EVENT_ID = 4738
ACCOUNT_UNLOCKED_EVENT_ID = 4767
SECURITY_GROUP_CREATED_EVENT_ID = 4727
SECURITY_GROUP_DELETED_EVENT_ID = 4730
SECURITY_GROUP_MEMBER_ADDED_EVENT_ID = 4756
SECURITY_GROUP_MEMBER_REMOVED_EVENT_ID = 4757


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    event_id: int
    event_type: str
    user: str
    ip: str
    host: str
    message: str
    raw: dict


def _parse_timestamp(value: str) -> datetime:
    value = value.strip()
    if not value:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)
    if value.endswith("Z"):
        value = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        parsed = None
        for fmt in (
            "%Y/%m/%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%m/%d/%Y %I:%M:%S %p",
            "%m/%d/%Y %H:%M:%S",
        ):
            try:
                parsed = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
        if parsed is None:
            return datetime(1970, 1, 1, tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _normalize_event(payload: dict) -> Event:
    return Event(
        timestamp=_parse_timestamp(str(payload.get("timestamp", "1970-01-01T00:00:00Z"))),
        event_id=int(payload.get("event_id", 0)),
        event_type=str(payload.get("event_type", "unknown")),
        user=str(payload.get("user", "")),
        ip=str(payload.get("ip", "")),
        host=str(payload.get("host", "")),
        message=str(payload.get("message", "")),
        raw=payload,
    )


_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _extract_ip(value: str) -> str:
    if not value:
        return ""
    match = _IP_PATTERN.search(value)
    return match.group(0) if match else ""


def load_events_jsonl(path: str | Path) -> list[Event]:
    events: list[Event] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            payload = json.loads(line)
            events.append(_normalize_event(payload))
    return events


def load_events_csv(path: str | Path) -> list[Event]:
    events: list[Event] = []
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            if not row:
                continue
            normalized_row = {str(key).strip(): value for key, value in row.items() if key}
            timestamp = normalized_row.get("Date and Time", "") or normalized_row.get("TimeCreated", "")
            event_id = (
                normalized_row.get("Event ID", "")
                or normalized_row.get("EventID", "")
                or normalized_row.get("Id", "")
                or "0"
            )
            event_type = (
                normalized_row.get("Source", "")
                or normalized_row.get("Provider Name", "")
                or normalized_row.get("ProviderName", "")
                or "unknown"
            )
            user = (
                normalized_row.get("User", "")
                or normalized_row.get("Security UserID", "")
                or normalized_row.get("UserId", "")
                or ""
            )
            host = normalized_row.get("Computer", "") or normalized_row.get("MachineName", "") or ""
            message = normalized_row.get("Description", "") or normalized_row.get("Message", "") or ""
            ip = normalized_row.get("Source Network Address", "") or _extract_ip(message)
            payload = {
                "timestamp": timestamp,
                "event_id": event_id,
                "event_type": event_type,
                "user": user,
                "ip": ip,
                "host": host,
                "message": message,
            }
            events.append(_normalize_event(payload))
    return events


def load_events(path: str | Path) -> list[Event]:
    path = Path(path)
    if path.suffix.lower() == ".csv":
        return load_events_csv(path)
    return load_events_jsonl(path)


def _failed_logon_bursts(
    events: Iterable[Event],
    window: timedelta,
    min_failed: int,
) -> list[dict]:
    grouped: dict[tuple[str, str], list[datetime]] = defaultdict(list)
    for event in events:
        if event.event_id != FAILED_LOGON_EVENT_ID:
            continue
        if not event.user or not event.ip:
            continue
        grouped[(event.user, event.ip)].append(event.timestamp)

    findings: list[dict] = []
    for (user, ip), timestamps in grouped.items():
        timestamps.sort()
        window_times: deque[datetime] = deque()
        last_flag_until: datetime | None = None
        for ts in timestamps:
            window_times.append(ts)
            while window_times and ts - window_times[0] > window:
                window_times.popleft()
            if len(window_times) >= min_failed:
                if last_flag_until and ts <= last_flag_until:
                    continue
                last_flag_until = window_times[0] + window
                findings.append(
                    {
                        "user": user,
                        "ip": ip,
                        "count": len(window_times),
                        "start": window_times[0].isoformat(),
                        "end": window_times[-1].isoformat(),
                    }
                )
    return findings


def _events_by_id(events: Iterable[Event], event_id: int) -> list[Event]:
    return [event for event in events if event.event_id == event_id]


def _events_by_ids(events: Iterable[Event], event_ids: set[int]) -> list[Event]:
    return [event for event in events if event.event_id in event_ids]


def analyze_events(
    events: Iterable[Event],
    window_minutes: int = 5,
    min_failed: int = 5,
) -> dict:
    events_list = list(events)
    findings = {
        "failed_logon_bursts": _failed_logon_bursts(
            events_list,
            timedelta(minutes=window_minutes),
            min_failed,
        ),
        "successful_logons": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, SUCCESSFUL_LOGON_EVENT_ID)
        ],
        "privileged_logons": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, PRIVILEGED_LOGON_EVENT_ID)
        ],
        "explicit_credential_logons": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, EXPLICIT_CREDENTIALS_LOGON_EVENT_ID)
        ],
        "logoffs": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, LOGOFF_EVENT_ID)
        ],
        "account_lockouts": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, ACCOUNT_LOCKOUT_EVENT_ID)
        ],
        "kerberos_tgt_requests": [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, KERBEROS_TGT_REQUEST_EVENT_ID)
        ],
        "kerberos_tgs_requests": [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, KERBEROS_TGS_REQUEST_EVENT_ID)
        ],
        "kerberos_preauth_failures": [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, KERBEROS_PREAUTH_FAILURE_EVENT_ID)
        ],
        "ntlm_auth_failures": [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, NTLM_AUTH_FAILURE_EVENT_ID)
        ],
        "process_creations": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, PROCESS_CREATION_EVENT_ID)
        ],
        "scheduled_tasks": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, SCHEDULED_TASK_CREATED_EVENT_ID)
        ],
        "audit_policy_changes": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, AUDIT_POLICY_CHANGE_EVENT_ID)
        ],
        "logs_cleared": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, LOG_CLEARED_EVENT_ID)
        ],
        "account_management": [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_ids(
                events_list,
                {
                    ACCOUNT_ENABLED_EVENT_ID,
                    ACCOUNT_PASSWORD_CHANGE_EVENT_ID,
                    ACCOUNT_PASSWORD_RESET_EVENT_ID,
                    ACCOUNT_DISABLED_EVENT_ID,
                    ACCOUNT_CHANGED_EVENT_ID,
                    ACCOUNT_UNLOCKED_EVENT_ID,
                },
            )
        ],
        "security_group_changes": [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_ids(
                events_list,
                {
                    SECURITY_GROUP_CREATED_EVENT_ID,
                    SECURITY_GROUP_DELETED_EVENT_ID,
                    SECURITY_GROUP_MEMBER_ADDED_EVENT_ID,
                    SECURITY_GROUP_MEMBER_REMOVED_EVENT_ID,
                },
            )
        ],
        "service_installs": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_id(events_list, SERVICE_INSTALL_EVENT_ID)
        ],
        "account_changes": [
            {
                "timestamp": event.timestamp.isoformat(),
                "user": event.user,
                "host": event.host,
                "message": event.message,
            }
            for event in _events_by_ids(
                events_list,
                {USER_CREATED_EVENT_ID, *ADMIN_GROUP_ADD_EVENT_IDS},
            )
        ],
    }
    findings["counts"] = {key: len(value) for key, value in findings.items() if key != "counts"}
    return findings


def top_event_ids(events: Iterable[Event], limit: int = 20) -> list[tuple[int, int]]:
    counts = Counter(event.event_id for event in events)
    return counts.most_common(limit)
