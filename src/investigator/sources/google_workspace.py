"""Google Workspace connector — admin audit and login activity logs."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from investigator.sources.base import BaseSource
from investigator.timeline import Event

REPORTS_BASE = "https://admin.googleapis.com/admin/reports/v1"


class GoogleWorkspaceSource(BaseSource):
    """Collects audit logs from Google Workspace Admin SDK Reports API."""

    def __init__(self, config: dict[str, Any]) -> None:
        super().__init__(config)
        self._key_path = Path(config["service_account_key_path"])
        self._delegated_user: str = config["delegated_user"]
        self._customer_id: str = config["customer_id"]
        self._token: str | None = None

    def _authenticate(self) -> str:
        """Authenticate using a service account with domain-wide delegation.

        In production, use google-auth library for JWT signing.
        This implementation delegates to the installed google-auth library
        or raises if unavailable.
        """
        try:
            from google.oauth2 import service_account  # type: ignore[import-untyped]
            from google.auth.transport.requests import Request  # type: ignore[import-untyped]

            credentials = service_account.Credentials.from_service_account_file(
                str(self._key_path),
                scopes=["https://www.googleapis.com/auth/admin.reports.audit.readonly"],
                subject=self._delegated_user,
            )
            credentials.refresh(Request())
            self._token = credentials.token
        except ImportError:
            # Fallback: read token from key file's "token" field for testing
            key_data = json.loads(self._key_path.read_text())
            self._token = key_data.get("access_token", "")
            if not self._token:
                raise RuntimeError(
                    "google-auth library not installed and no access_token in key file. "
                    "Install google-auth: pip install google-auth"
                )

        return self._token  # type: ignore[return-value]

    def _headers(self) -> dict[str, str]:
        """Return authorization headers."""
        if self._token is None:
            self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    def collect_events(self, user: str, start: datetime, end: datetime) -> list[Event]:
        """Collect login, admin, and Drive activity for a user."""
        events: list[Event] = []

        for application in ("login", "admin", "drive"):
            events.extend(self._query_activity(user, start, end, application))

        return events

    def _query_activity(
        self, user: str, start: datetime, end: datetime, application: str
    ) -> list[Event]:
        """Query a single activity type from the Reports API."""
        events: list[Event] = []
        start_rfc = start.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        end_rfc = end.strftime("%Y-%m-%dT%H:%M:%S.000Z")

        url: str | None = (
            f"{REPORTS_BASE}/activity/users/{user}/{application}"
            f"?startTime={start_rfc}&endTime={end_rfc}&maxResults=100"
            f"&customerId={self._customer_id}"
        )

        while url:
            resp = httpx.get(url, headers=self._headers(), timeout=30)
            resp.raise_for_status()
            data = resp.json()

            for item in data.get("items", []):
                events.extend(self._parse_activity(item, application))

            # Handle pagination
            url = data.get("nextPageToken")
            if url:
                url = (
                    f"{REPORTS_BASE}/activity/users/{user}/{application}"
                    f"?startTime={start_rfc}&endTime={end_rfc}&maxResults=100"
                    f"&customerId={self._customer_id}&pageToken={url}"
                )

        return events

    @staticmethod
    def _parse_activity(item: dict[str, Any], application: str) -> list[Event]:
        """Parse a Reports API activity item into Event(s)."""
        events: list[Event] = []
        ts_str = item.get("id", {}).get("time", "")
        if not ts_str:
            return events

        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        ip_address = item.get("ipAddress", "Unknown")
        actor = item.get("actor", {}).get("email", "Unknown")

        for activity in item.get("events", []):
            event_name = activity.get("name", "unknown")
            event_type_str = activity.get("type", application)

            # Extract key parameters
            params = {
                p["name"]: p.get("value", p.get("multiValue", ""))
                for p in activity.get("parameters", [])
            }

            if application == "drive":
                doc_title = params.get("doc_title", "unknown document")
                details = f"{event_name}: {doc_title}, IP: {ip_address}"
                event_type = "Drive access"
            elif application == "login":
                details = f"{event_name}, IP: {ip_address}"
                event_type = "Login"
            else:
                details = f"{event_name}: {json.dumps(params)}, IP: {ip_address}"
                event_type = f"Admin: {event_type_str}"

            events.append(
                Event(
                    timestamp=ts,
                    source="Google",
                    event_type=event_type,
                    details=details,
                    raw=item,
                )
            )

        return events
