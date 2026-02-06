from datetime import datetime, timezone

from soc_log_analyzer.analyzer import Event, analyze_events


def _make_event(event_id: int, timestamp: str, user: str, ip: str) -> Event:
    return Event(
        timestamp=datetime.fromisoformat(timestamp).replace(tzinfo=timezone.utc),
        event_id=event_id,
        event_type="Security",
        user=user,
        ip=ip,
        host="host-01",
        message="test",
        raw={},
    )


def test_failed_logon_burst_detected() -> None:
    events = [
        _make_event(4625, "2026-02-07T10:00:00", "alex", "10.0.0.9"),
        _make_event(4625, "2026-02-07T10:01:00", "alex", "10.0.0.9"),
        _make_event(4625, "2026-02-07T10:02:00", "alex", "10.0.0.9"),
        _make_event(4625, "2026-02-07T10:03:00", "alex", "10.0.0.9"),
        _make_event(4625, "2026-02-07T10:04:00", "alex", "10.0.0.9"),
    ]
    findings = analyze_events(events, window_minutes=5, min_failed=5)
    assert findings["counts"]["failed_logon_bursts"] == 1


def test_privileged_logon_detected() -> None:
    events = [_make_event(4672, "2026-02-07T11:00:00", "soc-admin", "10.0.0.10")]
    findings = analyze_events(events)
    assert findings["counts"]["privileged_logons"] == 1
