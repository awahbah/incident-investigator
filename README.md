# Incident Investigator

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A CLI tool for building investigation timelines by correlating logs across multiple enterprise data sources. Designed for IT and HR investigations where you need a single, chronological view of a subject's activity across Entra ID, Google Workspace, and email metadata.

> **Authorized Use Only** — This tool is intended exclusively for investigations authorized by HR, Legal, or Security leadership. Only examine data within the scope explicitly granted. All investigation activity should be documented and follow your organization's chain-of-custody procedures. Never use this tool for unauthorized surveillance.

## Architecture

```mermaid
graph TD
    CLI[CLI - Click] --> TB[Timeline Builder]
    TB --> N[Normalizer - UTC]
    TB --> D[Deduplicator]
    TB --> AD[Anomaly Detector]
    TB --> RG[Report Generator]

    TB --> S1[Entra ID Connector]
    TB --> S2[Google Workspace Connector]
    TB --> S3[Email Header Parser]

    S1 -->|Graph API| ENTRA[(Entra ID Sign-in Logs)]
    S2 -->|Admin SDK| GWS[(Google Workspace Audit Logs)]
    S3 -->|.eml files| EML[(Email Headers)]

    RG --> MD[Markdown Report]
    RG --> CSV[CSV Export]
    RG --> JSON[JSON Export]
```

## Supported Data Sources

| Source               | Data Collected                                                                    | Auth Method                                    |
| -------------------- | --------------------------------------------------------------------------------- | ---------------------------------------------- |
| **Entra ID**         | Sign-in logs (IP, location, device, app, success/failure)                         | Azure AD app registration (client credentials) |
| **Google Workspace** | Admin audit logs, login activity, Drive file access                               | Service account with domain-wide delegation    |
| **Email Headers**    | Timestamps, routing hops, SPF/DKIM/DMARC results (metadata only, no body content) | Local `.eml` file access                       |

## Installation

```bash
# Clone the repository
git clone https://github.com/your-org/incident-investigator.git
cd incident-investigator

# Create a virtual environment
python -m venv .venv
source .venv/bin/activate

# Install in development mode
pip install -e .

# Or install dependencies directly
pip install -r requirements.txt
```

## Configuration

Copy the example config and fill in your credentials:

```bash
cp config/config.example.yaml config/config.yaml
```

Never commit `config/config.yaml` — it contains secrets. The example file has placeholders showing what is needed for each source.

## Usage

### Build a timeline

```bash
# Investigate a user over a date range
investigate timeline --user jane.doe@company.com --start 2026-03-01 --end 2026-03-15

# Use a specific config file
investigate timeline --user jane.doe@company.com --start 2026-03-01 --end 2026-03-15 --config ./config/config.yaml

# Only query specific sources
investigate timeline --user jane.doe@company.com --start 2026-03-01 --end 2026-03-15 --sources entra,email
```

### Export results

```bash
# Export to Markdown (default)
investigate export --format md --output report.md

# Export to CSV for spreadsheet analysis
investigate export --format csv --output timeline.csv

# Export to JSON for programmatic consumption
investigate export --format json --output timeline.json
```

### List configured sources

```bash
investigate sources
```

## Example Timeline Output

```
Investigation Timeline: jane.doe@company.com
Period: 2026-03-01T00:00:00Z to 2026-03-15T23:59:59Z
Generated: 2026-03-16T09:30:00Z

| Timestamp (UTC)       | Source         | Event Type      | Details                                      | Flags      |
|-----------------------|----------------|-----------------|----------------------------------------------|------------|
| 2026-03-02T03:14:22Z | Entra ID       | Sign-in         | IP: 198.51.100.44, App: Azure Portal, MFA: Y |            |
| 2026-03-02T03:15:01Z | Entra ID       | Sign-in         | IP: 203.0.113.12, App: Exchange Online        | OFF_HOURS  |
| 2026-03-02T03:17:45Z | Google         | Drive access    | Downloaded: Q4-Financials.xlsx               | BULK_OP    |
| 2026-03-02T03:18:02Z | Google         | Drive access    | Downloaded: Employee-Roster.csv              | BULK_OP    |
| 2026-03-05T14:22:00Z | Entra ID       | Sign-in         | IP: 45.33.32.156, Nairobi, KE               | IMP_TRAVEL |
| 2026-03-05T14:30:11Z | Email          | Received        | From: ext-recruiter@rival.com, SPF: pass     |            |
| 2026-03-10T09:00:00Z | Entra ID       | MFA change      | Removed phone, added FIDO2 key               | MFA_CHANGE |
```

### Anomaly Flags

| Flag         | Meaning                                                                      |
| ------------ | ---------------------------------------------------------------------------- |
| `OFF_HOURS`  | Activity outside business hours (configurable)                               |
| `IMP_TRAVEL` | Impossible travel — sign-ins from locations too far apart given the time gap |
| `BULK_OP`    | High-volume operations in a short window                                     |
| `MFA_CHANGE` | MFA method added, removed, or changed                                        |

## Development

```bash
# Run tests
python -m pytest tests/ -v

# Type checking
python -m mypy src/investigator/
```

## License

MIT License. See [LICENSE](LICENSE) for details.
