"""Timeline builder — ingests, normalizes, deduplicates, and sorts investigation events."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from investigator.anomaly import detect_anomalies


@dataclass
class Event:
    """A single normalized investigation event."""

    timestamp: datetime
    source: str
    event_type: str
    details: str
    flags: list[str] = field(default_factory=list)
    raw: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def dedup_key(self) -> str:
        """Key used for deduplication — same source/type/time within 1s are duplicates."""
        truncated = self.timestamp.replace(microsecond=0)
        return f"{self.source}|{self.event_type}|{truncated.isoformat()}|{self.details}"


@dataclass
class Timeline:
    """A complete investigation timeline."""

    events: list[Event]
    anomalies: list[str]


class TimelineBuilder:
    """Collects events from multiple sources and produces a unified timeline."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._config = config
        self._events: list[Event] = []

    def add_events(self, events: list[Event]) -> None:
        """Add a batch of events from a data source."""
        self._events.extend(events)

    def build(self) -> Timeline:
        """Normalize, deduplicate, sort, and flag anomalies."""
        normalized = [self._normalize(e) for e in self._events]
        deduped = self._deduplicate(normalized)
        deduped.sort(key=lambda e: e.timestamp)
        anomalies = detect_anomalies(deduped, self._config)
        return Timeline(events=deduped, anomalies=anomalies)

    @staticmethod
    def _normalize(event: Event) -> Event:
        """Ensure the event timestamp is in UTC."""
        if event.timestamp.tzinfo is None:
            event.timestamp = event.timestamp.replace(tzinfo=timezone.utc)
        else:
            event.timestamp = event.timestamp.astimezone(timezone.utc)
        return event

    @staticmethod
    def _deduplicate(events: list[Event]) -> list[Event]:
        """Remove duplicate events based on dedup_key."""
        seen: set[str] = set()
        unique: list[Event] = []
        for event in events:
            key = event.dedup_key
            if key not in seen:
                seen.add(key)
                unique.append(event)
        return unique
