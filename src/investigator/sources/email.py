"""Email header parser — extracts metadata from .eml files (no body content)."""

from __future__ import annotations

import email
import email.utils
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from investigator.sources.base import BaseSource
from investigator.timeline import Event


class EmailHeaderSource(BaseSource):
    """Parses email headers from .eml files for investigation metadata.

    Extracts only metadata — timestamps, routing, sender/recipient,
    and authentication results. Never reads message body content.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        super().__init__(config)
        self._eml_directory = Path(config["eml_directory"])

    def collect_events(self, user: str, start: datetime, end: datetime) -> list[Event]:
        """Scan .eml files and extract header metadata for the target user."""
        events: list[Event] = []

        if not self._eml_directory.exists():
            return events

        for eml_path in self._eml_directory.glob("*.eml"):
            event = self._parse_eml(eml_path, user, start, end)
            if event is not None:
                events.append(event)

        return events

    @staticmethod
    def _parse_eml(path: Path, user: str, start: datetime, end: datetime) -> Event | None:
        """Parse a single .eml file and return an Event if it matches the user/range.

        Returns None if the email is outside the date range or doesn't involve the user.
        """
        raw_bytes = path.read_bytes()
        msg = email.message_from_bytes(raw_bytes)

        # Extract headers (metadata only)
        from_addr = msg.get("From", "")
        to_addr = msg.get("To", "")
        subject_raw = msg.get("Subject", "(no subject)")
        date_str = msg.get("Date", "")
        message_id = msg.get("Message-ID", "")

        # Check if user is involved
        user_lower = user.lower()
        if user_lower not in from_addr.lower() and user_lower not in to_addr.lower():
            return None

        # Parse date
        ts = _parse_email_date(date_str)
        if ts is None:
            return None

        if ts < start or ts > end:
            return None

        # Determine direction
        direction = "Sent" if user_lower in from_addr.lower() else "Received"

        # Extract routing hops from Received headers
        received_headers = msg.get_all("Received", [])
        hop_count = len(received_headers)

        # Extract authentication results
        auth_results = msg.get("Authentication-Results", "")
        spf = _extract_auth_result(auth_results, "spf")
        dkim = _extract_auth_result(auth_results, "dkim")
        dmarc = _extract_auth_result(auth_results, "dmarc")

        other_party = from_addr if direction == "Received" else to_addr

        details = (
            f"{direction}, From: {from_addr}, To: {to_addr}, "
            f"Hops: {hop_count}, SPF: {spf}, DKIM: {dkim}, DMARC: {dmarc}"
        )

        return Event(
            timestamp=ts,
            source="Email",
            event_type=direction,
            details=details,
            raw={
                "message_id": message_id,
                "from": from_addr,
                "to": to_addr,
                "subject": subject_raw,
                "hops": hop_count,
                "spf": spf,
                "dkim": dkim,
                "dmarc": dmarc,
                "file": str(path),
            },
        )


def _parse_email_date(date_str: str) -> datetime | None:
    """Parse an email Date header into a timezone-aware datetime."""
    if not date_str:
        return None
    parsed = email.utils.parsedate_to_datetime(date_str)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _extract_auth_result(auth_header: str, mechanism: str) -> str:
    """Extract a specific authentication result (spf, dkim, dmarc) from the header."""
    if not auth_header:
        return "N/A"
    for part in auth_header.split(";"):
        part = part.strip()
        if part.lower().startswith(mechanism):
            # e.g., "spf=pass" or "dkim=fail (reason)"
            if "=" in part:
                return part.split("=", 1)[1].split()[0]
    return "N/A"
