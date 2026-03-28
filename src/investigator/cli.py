"""CLI interface for Incident Investigator."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from investigator import __version__
from investigator.config import load_config
from investigator.report import export_csv, export_json, export_markdown
from investigator.sources.email import EmailHeaderSource
from investigator.sources.entra import EntraIDSource
from investigator.sources.google_workspace import GoogleWorkspaceSource
from investigator.timeline import TimelineBuilder

console = Console()

DEFAULT_CONFIG = Path("config/config.yaml")

SOURCE_REGISTRY: dict[str, type] = {
    "entra": EntraIDSource,
    "google_workspace": GoogleWorkspaceSource,
    "email": EmailHeaderSource,
}


@click.group()
@click.version_option(version=__version__, prog_name="investigate")
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, path_type=Path),
    default=DEFAULT_CONFIG,
    help="Path to configuration YAML file.",
)
@click.pass_context
def cli(ctx: click.Context, config_path: Path) -> None:
    """Incident Investigator — build investigation timelines from enterprise log sources."""
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config_path


@cli.command()
@click.option("--user", required=True, help="User principal name (UPN) to investigate.")
@click.option("--start", required=True, type=click.DateTime(), help="Start date (ISO 8601).")
@click.option("--end", required=True, type=click.DateTime(), help="End date (ISO 8601).")
@click.option(
    "--sources",
    default=None,
    help="Comma-separated list of sources to query. Defaults to all enabled.",
)
@click.pass_context
def timeline(
    ctx: click.Context,
    user: str,
    start: datetime,
    end: datetime,
    sources: str | None,
) -> None:
    """Build an investigation timeline for a user over a date range."""
    config = load_config(ctx.obj["config_path"])

    # Ensure UTC
    start_utc = start.replace(tzinfo=timezone.utc) if start.tzinfo is None else start
    end_utc = end.replace(tzinfo=timezone.utc) if end.tzinfo is None else end

    # Determine which sources to query
    requested = set(sources.split(",")) if sources else None

    builder = TimelineBuilder(config)

    for name, source_cls in SOURCE_REGISTRY.items():
        source_config = config.get("sources", {}).get(name, {})
        if not source_config.get("enabled", False):
            continue
        if requested and name not in requested:
            continue

        console.print(f"[bold blue]Collecting from {name}...[/bold blue]")
        source = source_cls(source_config)
        try:
            events = source.collect_events(user, start_utc, end_utc)
            builder.add_events(events)
            console.print(f"  Collected {len(events)} events from {name}.")
        except Exception as exc:
            console.print(f"  [bold red]Error collecting from {name}: {exc}[/bold red]")

    tl = builder.build()
    console.print(
        f"\n[bold green]Timeline built: {len(tl.events)} events, "
        f"{len(tl.anomalies)} anomalies flagged.[/bold green]\n"
    )

    # Store timeline in context for export
    ctx.obj["timeline"] = tl

    # Print summary table
    table = Table(title=f"Investigation Timeline: {user}")
    table.add_column("Timestamp (UTC)", style="cyan")
    table.add_column("Source")
    table.add_column("Event Type")
    table.add_column("Details")
    table.add_column("Flags", style="bold red")

    for event in tl.events:
        flags = ", ".join(event.flags) if event.flags else ""
        table.add_row(
            event.timestamp.isoformat(),
            event.source,
            event.event_type,
            event.details,
            flags,
        )

    console.print(table)


@cli.command()
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["csv", "json", "md"]),
    default="md",
    help="Output format.",
)
@click.option("--output", required=True, type=click.Path(path_type=Path), help="Output file path.")
@click.option(
    "--input",
    "input_file",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Load a previously exported JSON timeline.",
)
@click.pass_context
def export(ctx: click.Context, fmt: str, output: Path, input_file: Path | None) -> None:
    """Export the investigation timeline to a file."""
    tl = ctx.obj.get("timeline")

    if tl is None and input_file is None:
        raise click.UsageError(
            "No timeline in context. Run 'timeline' first or provide --input with a JSON file."
        )

    if input_file is not None:
        import json
        from investigator.timeline import Event, Timeline

        raw = json.loads(input_file.read_text())
        events = [
            Event(
                timestamp=datetime.fromisoformat(e["timestamp"]),
                source=e["source"],
                event_type=e["event_type"],
                details=e["details"],
                flags=e.get("flags", []),
                raw=e.get("raw"),
            )
            for e in raw.get("events", [])
        ]
        tl = Timeline(events=events, anomalies=[])

    exporters = {
        "csv": export_csv,
        "json": export_json,
        "md": export_markdown,
    }
    exporters[fmt](tl, output)
    console.print(f"[bold green]Exported timeline to {output}[/bold green]")


@cli.command(name="sources")
@click.pass_context
def list_sources(ctx: click.Context) -> None:
    """List available and configured data sources."""
    config = load_config(ctx.obj["config_path"])

    table = Table(title="Data Sources")
    table.add_column("Source", style="bold")
    table.add_column("Enabled")
    table.add_column("Status")

    for name in SOURCE_REGISTRY:
        source_config = config.get("sources", {}).get(name, {})
        enabled = source_config.get("enabled", False)
        status = "Configured" if source_config else "Not configured"
        table.add_row(
            name,
            "[green]Yes[/green]" if enabled else "[red]No[/red]",
            status,
        )

    console.print(table)


if __name__ == "__main__":
    cli()
