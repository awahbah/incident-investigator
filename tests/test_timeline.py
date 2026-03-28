"""Unit tests for the timeline builder."""

from __future__ import annotations

from datetime import datetime, timezone


from investigator.timeline import Event, TimelineBuilder


def _make_event(
    ts: datetime,
    source: str = "TestSource",
    event_type: str = "test",
    details: str = "test event",
    flags: list[str] | None = None,
) -> Event:
    """Helper to create test events."""
    return Event(
        timestamp=ts,
        source=source,
        event_type=event_type,
        details=details,
        flags=flags or [],
    )


class TestEventDedupKey:
    """Tests for Event.dedup_key."""

    def test_same_events_same_key(self) -> None:
        ts = datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc)
        e1 = _make_event(ts, details="login attempt")
        e2 = _make_event(ts, details="login attempt")
        assert e1.dedup_key == e2.dedup_key

    def test_microsecond_difference_same_key(self) -> None:
        """Events within the same second should have the same dedup key."""
        ts1 = datetime(2026, 3, 15, 10, 30, 0, 0, tzinfo=timezone.utc)
        ts2 = datetime(2026, 3, 15, 10, 30, 0, 500000, tzinfo=timezone.utc)
        e1 = _make_event(ts1, details="same event")
        e2 = _make_event(ts2, details="same event")
        assert e1.dedup_key == e2.dedup_key

    def test_different_source_different_key(self) -> None:
        ts = datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc)
        e1 = _make_event(ts, source="Entra ID", details="login")
        e2 = _make_event(ts, source="Google", details="login")
        assert e1.dedup_key != e2.dedup_key

    def test_different_details_different_key(self) -> None:
        ts = datetime(2026, 3, 15, 10, 30, 0, tzinfo=timezone.utc)
        e1 = _make_event(ts, details="login success")
        e2 = _make_event(ts, details="login failure")
        assert e1.dedup_key != e2.dedup_key


class TestTimelineBuilder:
    """Tests for TimelineBuilder."""

    def _default_config(self) -> dict:
        return {
            "business_hours": {
                "start": "08:00",
                "end": "18:00",
                "timezone": "UTC",
                "work_days": [1, 2, 3, 4, 5],
            },
            "anomaly": {
                "max_travel_speed_kmh": 900,
                "bulk_operation_threshold": 10,
                "bulk_operation_window_minutes": 5,
            },
        }

    def test_empty_timeline(self) -> None:
        builder = TimelineBuilder(self._default_config())
        tl = builder.build()
        assert len(tl.events) == 0
        assert len(tl.anomalies) == 0

    def test_events_sorted_chronologically(self) -> None:
        config = self._default_config()
        builder = TimelineBuilder(config)

        ts_late = datetime(2026, 3, 15, 14, 0, 0, tzinfo=timezone.utc)
        ts_early = datetime(2026, 3, 15, 9, 0, 0, tzinfo=timezone.utc)
        ts_mid = datetime(2026, 3, 15, 11, 0, 0, tzinfo=timezone.utc)

        builder.add_events(
            [
                _make_event(ts_late, details="late"),
                _make_event(ts_early, details="early"),
                _make_event(ts_mid, details="mid"),
            ]
        )

        tl = builder.build()
        assert tl.events[0].details == "early"
        assert tl.events[1].details == "mid"
        assert tl.events[2].details == "late"

    def test_deduplication(self) -> None:
        config = self._default_config()
        builder = TimelineBuilder(config)

        ts = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)
        builder.add_events(
            [
                _make_event(ts, details="same event"),
                _make_event(ts, details="same event"),
                _make_event(ts, details="different event"),
            ]
        )

        tl = builder.build()
        assert len(tl.events) == 2

    def test_naive_timestamps_normalized_to_utc(self) -> None:
        config = self._default_config()
        builder = TimelineBuilder(config)

        naive_ts = datetime(2026, 3, 15, 10, 0, 0)  # No tzinfo
        builder.add_events([_make_event(naive_ts)])

        tl = builder.build()
        assert tl.events[0].timestamp.tzinfo is not None
        assert tl.events[0].timestamp.tzinfo == timezone.utc

    def test_multiple_sources_merged(self) -> None:
        config = self._default_config()
        builder = TimelineBuilder(config)

        ts1 = datetime(2026, 3, 15, 9, 0, 0, tzinfo=timezone.utc)
        ts2 = datetime(2026, 3, 15, 10, 0, 0, tzinfo=timezone.utc)

        builder.add_events([_make_event(ts1, source="Entra ID", details="sign-in")])
        builder.add_events([_make_event(ts2, source="Google", details="drive access")])

        tl = builder.build()
        assert len(tl.events) == 2
        assert tl.events[0].source == "Entra ID"
        assert tl.events[1].source == "Google"

    def test_off_hours_flagged(self) -> None:
        config = self._default_config()
        builder = TimelineBuilder(config)

        # 3 AM UTC on a Wednesday — outside business hours
        ts = datetime(2026, 3, 18, 3, 0, 0, tzinfo=timezone.utc)
        builder.add_events([_make_event(ts)])

        tl = builder.build()
        assert "OFF_HOURS" in tl.events[0].flags

    def test_business_hours_not_flagged(self) -> None:
        config = self._default_config()
        builder = TimelineBuilder(config)

        # 10 AM UTC on a Wednesday — within business hours
        ts = datetime(2026, 3, 18, 10, 0, 0, tzinfo=timezone.utc)
        builder.add_events([_make_event(ts)])

        tl = builder.build()
        assert "OFF_HOURS" not in tl.events[0].flags
