"""Entra ID (Azure AD) connector — sign-in logs via Microsoft Graph API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

from investigator.sources.base import BaseSource
from investigator.timeline import Event

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
LOGIN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"


class EntraIDSource(BaseSource):
    """Collects sign-in logs from Entra ID via the Microsoft Graph API."""

    def __init__(self, config: dict[str, Any]) -> None:
        super().__init__(config)
        self._tenant_id: str = config["tenant_id"]
        self._client_id: str = config["client_id"]
        self._client_secret: str = config["client_secret"]
        self._token: str | None = None

    def _authenticate(self) -> str:
        """Acquire an OAuth2 access token using client credentials."""
        url = LOGIN_URL.format(tenant_id=self._tenant_id)
        payload = {
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "scope": "https://graph.microsoft.com/.default",
        }
        resp = httpx.post(url, data=payload, timeout=30)
        resp.raise_for_status()
        self._token = resp.json()["access_token"]
        return self._token

    def _headers(self) -> dict[str, str]:
        """Return authorization headers, authenticating if needed."""
        if self._token is None:
            self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    def collect_events(self, user: str, start: datetime, end: datetime) -> list[Event]:
        """Collect sign-in logs for a user from Entra ID.

        Handles pagination via @odata.nextLink.
        """
        events: list[Event] = []
        # OData filter for user and date range
        start_iso = start.strftime("%Y-%m-%dT%H:%M:%SZ")
        end_iso = end.strftime("%Y-%m-%dT%H:%M:%SZ")
        odata_filter = (
            f"userPrincipalName eq '{user}' "
            f"and createdDateTime ge {start_iso} "
            f"and createdDateTime le {end_iso}"
        )
        url: str | None = f"{GRAPH_BASE}/auditLogs/signIns?$filter={odata_filter}&$top=100"

        while url:
            resp = httpx.get(url, headers=self._headers(), timeout=30)
            resp.raise_for_status()
            data = resp.json()

            for entry in data.get("value", []):
                events.append(self._parse_sign_in(entry))

            # Handle pagination
            url = data.get("@odata.nextLink")

        return events

    @staticmethod
    def _parse_sign_in(entry: dict[str, Any]) -> Event:
        """Parse a Graph API sign-in log entry into an Event."""
        ts = datetime.fromisoformat(entry["createdDateTime"].replace("Z", "+00:00"))

        location_info = entry.get("location", {})
        city = location_info.get("city", "Unknown")
        country = location_info.get("countryOrRegion", "")

        device_info = entry.get("deviceDetail", {})
        device = device_info.get("displayName", device_info.get("operatingSystem", "Unknown"))

        ip_address = entry.get("ipAddress", "Unknown")
        app = entry.get("appDisplayName", "Unknown")
        status = entry.get("status", {})
        success = status.get("errorCode", 1) == 0
        mfa_detail = entry.get("mfaDetail", {})
        mfa_method = mfa_detail.get("authMethod", "N/A") if mfa_detail else "N/A"

        details = (
            f"IP: {ip_address}, App: {app}, "
            f"Location: {city} {country}, Device: {device}, "
            f"Success: {'Y' if success else 'N'}, MFA: {mfa_method}"
        )

        # Detect MFA change events
        event_type = "Sign-in"
        resource = entry.get("resourceDisplayName", "")
        if "mfa" in resource.lower() or "authentication" in resource.lower():
            event_type = "MFA change"

        return Event(
            timestamp=ts,
            source="Entra ID",
            event_type=event_type,
            details=details,
            raw=entry,
        )
