from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import (
    analyze_events,
    load_events,
    load_events_csv,
    load_events_jsonl,
    top_event_ids,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze Windows event logs for suspicious activity.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default="data/sample_events.jsonl",
        help="Path to JSONL or CSV event log file.",
    )
    parser.add_argument(
        "--format",
        choices=["auto", "jsonl", "csv"],
        default="auto",
        help="Input format. Defaults to auto based on file extension.",
    )
    parser.add_argument(
        "--window-min",
        type=int,
        default=5,
        help="Window size in minutes for failed logon bursts.",
    )
    parser.add_argument(
        "--min-failed",
        type=int,
        default=5,
        help="Minimum failed logons in window to flag.",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Output findings as JSON.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Show counts only without detailed events.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Max events to show per section (use 0 to show all).",
    )
    parser.add_argument(
        "--top-ids",
        type=int,
        default=0,
        help="Show top N event IDs from the input and exit.",
    )
    return parser


def _format_report(findings: dict, *, summary: bool, limit: int) -> str:
    lines: list[str] = []
    counts = findings.get("counts", {})
    lines.append("SOC Log Analyzer Report")
    lines.append("========================")
    lines.append(f"Failed logon bursts: {counts.get('failed_logon_bursts', 0)}")
    lines.append(f"Successful logons: {counts.get('successful_logons', 0)}")
    lines.append(f"Privileged logons: {counts.get('privileged_logons', 0)}")
    lines.append(f"Explicit credential logons: {counts.get('explicit_credential_logons', 0)}")
    lines.append(f"Logoffs: {counts.get('logoffs', 0)}")
    lines.append(f"Account lockouts: {counts.get('account_lockouts', 0)}")
    lines.append(f"Kerberos TGT requests: {counts.get('kerberos_tgt_requests', 0)}")
    lines.append(f"Kerberos TGS requests: {counts.get('kerberos_tgs_requests', 0)}")
    lines.append(f"Kerberos pre-auth failures: {counts.get('kerberos_preauth_failures', 0)}")
    lines.append(f"NTLM auth failures: {counts.get('ntlm_auth_failures', 0)}")
    lines.append(f"Process creations: {counts.get('process_creations', 0)}")
    lines.append(f"Scheduled tasks: {counts.get('scheduled_tasks', 0)}")
    lines.append(f"Audit policy changes: {counts.get('audit_policy_changes', 0)}")
    lines.append(f"Logs cleared: {counts.get('logs_cleared', 0)}")
    lines.append(f"Account management: {counts.get('account_management', 0)}")
    lines.append(f"Security group changes: {counts.get('security_group_changes', 0)}")
    lines.append(f"Service installs: {counts.get('service_installs', 0)}")
    lines.append(f"Account changes: {counts.get('account_changes', 0)}")
    if summary:
        return "\n".join(lines)

    def _apply_limit(items: list[dict]) -> tuple[list[dict], int]:
        if limit == 0 or limit >= len(items):
            return items, 0
        return items[:limit], len(items) - limit

    if findings.get("failed_logon_bursts"):
        lines.append("")
        lines.append("Failed logon bursts")
        lines.append("-------------------")
        bursts, remaining = _apply_limit(findings["failed_logon_bursts"])
        for burst in bursts:
            lines.append(
                f"{burst['user']} from {burst['ip']} => {burst['count']} attempts"
                f" between {burst['start']} and {burst['end']}"
            )
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("successful_logons"):
        lines.append("")
        lines.append("Successful logons")
        lines.append("-----------------")
        events, remaining = _apply_limit(findings["successful_logons"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("privileged_logons"):
        lines.append("")
        lines.append("Privileged logons")
        lines.append("-----------------")
        events, remaining = _apply_limit(findings["privileged_logons"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("explicit_credential_logons"):
        lines.append("")
        lines.append("Explicit credential logons")
        lines.append("--------------------------")
        events, remaining = _apply_limit(findings["explicit_credential_logons"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("logoffs"):
        lines.append("")
        lines.append("Logoffs")
        lines.append("-------")
        events, remaining = _apply_limit(findings["logoffs"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("account_lockouts"):
        lines.append("")
        lines.append("Account lockouts")
        lines.append("----------------")
        events, remaining = _apply_limit(findings["account_lockouts"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("kerberos_tgt_requests"):
        lines.append("")
        lines.append("Kerberos TGT requests")
        lines.append("---------------------")
        events, remaining = _apply_limit(findings["kerberos_tgt_requests"])
        for event in events:
            lines.append(
                f"{event['timestamp']} {event['user']} {event['host']}"
                f" [event_id={event['event_id']}] {event['message']}"
            )
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("kerberos_tgs_requests"):
        lines.append("")
        lines.append("Kerberos TGS requests")
        lines.append("---------------------")
        events, remaining = _apply_limit(findings["kerberos_tgs_requests"])
        for event in events:
            lines.append(
                f"{event['timestamp']} {event['user']} {event['host']}"
                f" [event_id={event['event_id']}] {event['message']}"
            )
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("kerberos_preauth_failures"):
        lines.append("")
        lines.append("Kerberos pre-auth failures")
        lines.append("--------------------------")
        events, remaining = _apply_limit(findings["kerberos_preauth_failures"])
        for event in events:
            lines.append(
                f"{event['timestamp']} {event['user']} {event['host']}"
                f" [event_id={event['event_id']}] {event['message']}"
            )
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("ntlm_auth_failures"):
        lines.append("")
        lines.append("NTLM auth failures")
        lines.append("------------------")
        events, remaining = _apply_limit(findings["ntlm_auth_failures"])
        for event in events:
            lines.append(
                f"{event['timestamp']} {event['user']} {event['host']}"
                f" [event_id={event['event_id']}] {event['message']}"
            )
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("process_creations"):
        lines.append("")
        lines.append("Process creations")
        lines.append("-----------------")
        events, remaining = _apply_limit(findings["process_creations"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("scheduled_tasks"):
        lines.append("")
        lines.append("Scheduled tasks")
        lines.append("---------------")
        events, remaining = _apply_limit(findings["scheduled_tasks"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("audit_policy_changes"):
        lines.append("")
        lines.append("Audit policy changes")
        lines.append("--------------------")
        events, remaining = _apply_limit(findings["audit_policy_changes"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("logs_cleared"):
        lines.append("")
        lines.append("Logs cleared")
        lines.append("------------")
        events, remaining = _apply_limit(findings["logs_cleared"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("account_management"):
        lines.append("")
        lines.append("Account management")
        lines.append("------------------")
        events, remaining = _apply_limit(findings["account_management"])
        for event in events:
            lines.append(
                f"{event['timestamp']} {event['user']} {event['host']}"
                f" [event_id={event['event_id']}] {event['message']}"
            )
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("security_group_changes"):
        lines.append("")
        lines.append("Security group changes")
        lines.append("----------------------")
        events, remaining = _apply_limit(findings["security_group_changes"])
        for event in events:
            lines.append(
                f"{event['timestamp']} {event['user']} {event['host']}"
                f" [event_id={event['event_id']}] {event['message']}"
            )
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("service_installs"):
        lines.append("")
        lines.append("Service installs")
        lines.append("----------------")
        events, remaining = _apply_limit(findings["service_installs"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    if findings.get("account_changes"):
        lines.append("")
        lines.append("Account changes")
        lines.append("---------------")
        events, remaining = _apply_limit(findings["account_changes"])
        for event in events:
            lines.append(f"{event['timestamp']} {event['user']} {event['host']} {event['message']}")
        if remaining:
            lines.append(f"... and {remaining} more")

    return "\n".join(lines)


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    path = Path(args.path)
    if not path.exists():
        parser.error(f"File not found: {path}")

    if args.format == "csv":
        events = load_events_csv(path)
    elif args.format == "jsonl":
        events = load_events_jsonl(path)
    else:
        events = load_events(path)

    if args.top_ids:
        top_ids = top_event_ids(events, limit=args.top_ids)
        print("Top Event IDs")
        print("=============")
        for event_id, count in top_ids:
            print(f"{event_id}: {count}")
        return 0
    findings = analyze_events(
        events,
        window_minutes=args.window_min,
        min_failed=args.min_failed,
    )

    if args.json_output:
        print(json.dumps(findings, indent=2))
    else:
        print(_format_report(findings, summary=args.summary, limit=args.limit))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
