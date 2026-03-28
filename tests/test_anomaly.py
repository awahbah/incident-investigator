"""Unit tests for anomaly detection."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta

import pytest

from investigator.anomaly import (
    OFF_HOURS,
    IMP_TRAVEL,
    BULK_OP,
    MFA_CHANGE,
    detect_off_hours,
    detect_impossible_travel,
    detect_bulk_operations,
    detect_mfa_changes,
    _haversine_km,
)
from investigator.timeline import Event


def _make_event(
    ts: datetime,
    source: str = "TestSource",
    event_type: str = "test",
    details: str = "test event",
    raw: dict | None = None,
) -> Event:
    return Event(
        timestamp=ts,
        source=source,
        event_type=event_type,
        details=details,
        raw=raw,
    )


DEFAULT_CONFIG: dict = {
    "business_hours": {
        "start": "08:00",
        "end": "18:00",
        "timezone": "UTC",
        "work_days": [1, 2, 3, 4, 5],
    },
    "anomaly": {
        "max_travel_speed_kmh": 900,
        "bulk_operation_threshold": 5,
        "bulk_operation_window_minutes": 5,
    },
}


class TestOffHours:
    """Tests for off-hours anomaly detection."""

    def test_weekend_flagged(self) -> None:
        # Saturday
        ts = datetime(2026, 3, 21, 10, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts)]
        detect_off_hours(events, DEFAULT_CONFIG)
        assert OFF_HOURS in events[0].flags

    def test_late_night_flagged(self) -> None:
        # Wednesday at 2 AM
        ts = datetime(2026, 3, 18, 2, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts)]
        detect_off_hours(events, DEFAULT_CONFIG)
        assert OFF_HOURS in events[0].flags

    def test_business_hours_not_flagged(self) -> None:
        # Wednesday at 10 AM
        ts = datetime(2026, 3, 18, 10, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts)]
        detect_off_hours(events, DEFAULT_CONFIG)
        assert OFF_HOURS not in events[0].flags

    def test_boundary_start_not_flagged(self) -> None:
        # Exactly at start of business hours
        ts = datetime(2026, 3, 18, 8, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts)]
        detect_off_hours(events, DEFAULT_CONFIG)
        assert OFF_HOURS not in events[0].flags

    def test_boundary_end_flagged(self) -> None:
        # Exactly at end of business hours (18:00 is >= end, so off-hours)
        ts = datetime(2026, 3, 18, 18, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts)]
        detect_off_hours(events, DEFAULT_CONFIG)
        assert OFF_HOURS in events[0].flags

    def test_no_duplicate_flags(self) -> None:
        ts = datetime(2026, 3, 21, 10, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts)]
        detect_off_hours(events, DEFAULT_CONFIG)
        detect_off_hours(events, DEFAULT_CONFIG)
        assert events[0].flags.count(OFF_HOURS) == 1


class TestImpossibleTravel:
    """Tests for impossible travel detection."""

    def test_impossible_travel_flagged(self) -> None:
        # New York to London in 30 minutes
        ts1 = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        ts2 = datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc)

        events = [
            _make_event(
                ts1,
                raw={
                    "location": {"geoCoordinates": {"latitude": 40.7128, "longitude": -74.0060}},
                },
            ),
            _make_event(
                ts2,
                raw={
                    "location": {"geoCoordinates": {"latitude": 51.5074, "longitude": -0.1278}},
                },
            ),
        ]
        detect_impossible_travel(events, DEFAULT_CONFIG)
        assert IMP_TRAVEL in events[1].flags

    def test_reasonable_travel_not_flagged(self) -> None:
        # Same city, 1 hour apart
        ts1 = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        ts2 = datetime(2026, 3, 15, 11, 0, 0, tzinfo=timezone.utc)

        events = [
            _make_event(
                ts1,
                raw={
                    "location": {"geoCoordinates": {"latitude": 40.7128, "longitude": -74.0060}},
                },
            ),
            _make_event(
                ts2,
                raw={
                    "location": {"geoCoordinates": {"latitude": 40.7580, "longitude": -73.9855}},
                },
            ),
        ]
        detect_impossible_travel(events, DEFAULT_CONFIG)
        assert IMP_TRAVEL not in events[1].flags

    def test_no_location_data_skipped(self) -> None:
        ts1 = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        ts2 = datetime(2026, 3, 15, 10, 1, 0, tzinfo=timezone.utc)
        events = [_make_event(ts1), _make_event(ts2)]
        # Should not raise
        summaries = detect_impossible_travel(events, DEFAULT_CONFIG)
        assert len(summaries) == 0


class TestBulkOperations:
    """Tests for bulk operation detection."""

    def test_bulk_flagged(self) -> None:
        base = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        # 5 events within 2 minutes (threshold is 5)
        events = [
            _make_event(base + timedelta(seconds=i * 20), details=f"op {i}") for i in range(5)
        ]
        detect_bulk_operations(events, DEFAULT_CONFIG)
        assert all(BULK_OP in e.flags for e in events)

    def test_below_threshold_not_flagged(self) -> None:
        base = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        # 3 events (below threshold of 5)
        events = [
            _make_event(base + timedelta(seconds=i * 20), details=f"op {i}") for i in range(3)
        ]
        detect_bulk_operations(events, DEFAULT_CONFIG)
        assert all(BULK_OP not in e.flags for e in events)

    def test_spread_out_not_flagged(self) -> None:
        base = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        # 5 events but spread over 30 minutes (window is 5 min)
        events = [_make_event(base + timedelta(minutes=i * 6), details=f"op {i}") for i in range(5)]
        detect_bulk_operations(events, DEFAULT_CONFIG)
        assert all(BULK_OP not in e.flags for e in events)


class TestMFAChanges:
    """Tests for MFA change detection."""

    def test_mfa_event_type_flagged(self) -> None:
        ts = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts, event_type="MFA change", details="Added FIDO2 key")]
        detect_mfa_changes(events)
        assert MFA_CHANGE in events[0].flags

    def test_mfa_in_details_flagged(self) -> None:
        ts = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts, details="User removed MFA phone number")]
        detect_mfa_changes(events)
        assert MFA_CHANGE in events[0].flags

    def test_auth_method_in_details_flagged(self) -> None:
        ts = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts, details="Changed authentication method")]
        detect_mfa_changes(events)
        assert MFA_CHANGE in events[0].flags

    def test_normal_event_not_flagged(self) -> None:
        ts = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        events = [_make_event(ts, details="Normal sign-in from browser")]
        detect_mfa_changes(events)
        assert MFA_CHANGE not in events[0].flags


class TestHaversine:
    """Tests for the haversine distance calculation."""

    def test_same_point_zero_distance(self) -> None:
        assert _haversine_km(40.7128, -74.0060, 40.7128, -74.0060) == pytest.approx(0.0)

    def test_known_distance(self) -> None:
        # New York to London is approximately 5,570 km
        dist = _haversine_km(40.7128, -74.0060, 51.5074, -0.1278)
        assert 5500 < dist < 5700
