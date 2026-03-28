"""Abstract base class for investigation data source connectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from investigator.timeline import Event


class BaseSource(ABC):
    """Base class for all data source connectors.

    Each connector collects events for a given user within a date range
    and returns them as a list of normalized Event objects.
    """

    def __init__(self, config: dict[str, Any]) -> None:
        self._config = config

    @abstractmethod
    def collect_events(self, user: str, start: datetime, end: datetime) -> list[Event]:
        """Collect events for the specified user and date range.

        Args:
            user: User principal name (e.g., jane.doe@company.com).
            start: Start of the investigation window (UTC).
            end: End of the investigation window (UTC).

        Returns:
            List of Event objects from this source.
        """
        ...
