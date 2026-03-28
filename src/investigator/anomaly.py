"""Anomaly detection for investigation timelines."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from investigator.timeline import Event

# Anomaly flag constants
OFF_HOURS = "OFF_HOURS"
IMP_TRAVEL = "IMP_TRAVEL"
BULK_OP = "BULK_OP"
MFA_CHANGE = "MFA_CHANGE"


def detect_anomalies(events: list[Event], config: dict[str, Any]) -> list[str]:
    """Run all anomaly detectors and flag events in-place.

    Returns a summary list of anomaly descriptions found.
    """
    summaries: list[str] = []

    summaries.extend(detect_off_hours(events, config))
    summaries.extend(detect_impossible_travel(events, config))
    summaries.extend(detect_bulk_operations(events, config))
    summaries.extend(detect_mfa_changes(events))

    return summaries


def detect_off_hours(events: list[Event], config: dict[str, Any]) -> list[str]:
    """Flag events outside configured business hours."""
    bh = config.get("business_hours", {})
    start_hour = int(bh.get("start", "08:00").split(":")[0])
    end_hour = int(bh.get("end", "18:00").split(":")[0])
    work_days = set(bh.get("work_days", [1, 2, 3, 4, 5]))

    summaries: list[str] = []

    for event in events:
        hour = event.timestamp.hour
        # isoweekday: Monday=1, Sunday=7
        day = event.timestamp.isoweekday()
        if day not in work_days or hour < start_hour or hour >= end_hour:
            if OFF_HOURS not in event.flags:
                event.flags.append(OFF_HOURS)
                summaries.append(
                    f"Off-hours activity at {event.timestamp.isoformat()} from {event.source}"
                )

    return summaries


def detect_impossible_travel(events: list[Event], config: dict[str, Any]) -> list[str]:
    """Flag sign-in pairs that imply faster-than-possible travel."""
    max_speed = config.get("anomaly", {}).get("max_travel_speed_kmh", 900)

    # Only consider events with location data
    located_events = [e for e in events if e.raw and "location" in (e.raw or {})]

    summaries: list[str] = []

    for i in range(len(located_events) - 1):
        ev_a = located_events[i]
        ev_b = located_events[i + 1]

        loc_a = ev_a.raw.get("location", {}) if ev_a.raw else {}  # type: ignore[union-attr]
        loc_b = ev_b.raw.get("location", {}) if ev_b.raw else {}  # type: ignore[union-attr]

        lat_a = loc_a.get("geoCoordinates", {}).get("latitude")
        lon_a = loc_a.get("geoCoordinates", {}).get("longitude")
        lat_b = loc_b.get("geoCoordinates", {}).get("latitude")
        lon_b = loc_b.get("geoCoordinates", {}).get("longitude")

        if None in (lat_a, lon_a, lat_b, lon_b):
            continue

        distance_km = _haversine_km(lat_a, lon_a, lat_b, lon_b)
        time_diff = (ev_b.timestamp - ev_a.timestamp).total_seconds() / 3600  # hours

        if time_diff <= 0:
            continue

        speed = distance_km / time_diff
        if speed > max_speed:
            if IMP_TRAVEL not in ev_b.flags:
                ev_b.flags.append(IMP_TRAVEL)
                summaries.append(
                    f"Impossible travel: {distance_km:.0f}km in {time_diff:.1f}h "
                    f"({speed:.0f}km/h) at {ev_b.timestamp.isoformat()}"
                )

    return summaries


def detect_bulk_operations(events: list[Event], config: dict[str, Any]) -> list[str]:
    """Flag bursts of operations within a short time window."""
    anomaly_config = config.get("anomaly", {})
    threshold = anomaly_config.get("bulk_operation_threshold", 10)
    window_minutes = anomaly_config.get("bulk_operation_window_minutes", 5)
    window = timedelta(minutes=window_minutes)

    summaries: list[str] = []

    for i, event in enumerate(events):
        # Count events in the window starting from this event
        count = 0
        for j in range(i, len(events)):
            if events[j].timestamp - event.timestamp <= window:
                count += 1
            else:
                break

        if count >= threshold:
            # Flag all events in this burst
            for j in range(i, min(i + count, len(events))):
                if events[j].timestamp - event.timestamp <= window:
                    if BULK_OP not in events[j].flags:
                        events[j].flags.append(BULK_OP)

            summaries.append(
                f"Bulk operation: {count} events in {window_minutes}min "
                f"starting {event.timestamp.isoformat()}"
            )

    return summaries


def detect_mfa_changes(events: list[Event]) -> list[str]:
    """Flag any MFA-related changes."""
    summaries: list[str] = []

    for event in events:
        is_mfa = (
            "mfa" in event.event_type.lower()
            or "mfa" in event.details.lower()
            or "authentication method" in event.details.lower()
        )
        if is_mfa and MFA_CHANGE not in event.flags:
            event.flags.append(MFA_CHANGE)
            summaries.append(
                f"MFA change detected at {event.timestamp.isoformat()} "
                f"from {event.source}: {event.details}"
            )

    return summaries


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calculate the great-circle distance between two points in kilometers."""
    import math

    R = 6371.0  # Earth radius in km
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    )
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return R * c
