# Cloud IAM Risk Analyzer

![Report preview](docs/screenshots/report-preview.png)

## At a glance

| Area | Evidence |
| --- | --- |
| Strongest proof | AWS IAM policy checks, screenshot preview, sample policies, unit tests |
| Start here | [docs/screenshots/report-preview.png](docs/screenshots/report-preview.png) |
| Roadmap | [docs/roadmap.md](docs/roadmap.md) |
Cloud IAM Risk Analyzer reviews AWS IAM policy JSON and flags risky permission patterns such as wildcard actions, wildcard resources, sensitive permissions without conditions, and dangerous `iam:PassRole` usage.

## Features

- Parses AWS IAM policy JSON.
- Detects wildcard administrative permissions.
- Detects broad resource scope.
- Flags sensitive actions without conditions.
- Highlights `iam:PassRole` risk.
- Detects public principals in trust or resource policies.
- Checks whether sensitive actions require MFA conditions.
- Generates a Markdown risk report.
- Includes tests and sample data.

## Example Report

See [docs/examples/example_iam_risk_report.md](docs/examples/example_iam_risk_report.md) for a rendered sample finding report.

## Active Roadmap

See [Roadmap](ROADMAP.md) for planned improvements and maintenance direction.

## Quick Start

```bash
set PYTHONPATH=src
python -m cloud_iam_risk_analyzer.cli
python -m unittest discover -s tests -v
```

## Skills Demonstrated

- Cloud security fundamentals
- AWS IAM policy review
- Least-privilege thinking
- Public trust-policy risk analysis
- MFA control awareness
- Python JSON processing
- Security reporting

## Documentation

- [Case Study](docs/case-study.md)
- [Example Report](docs/examples/example_iam_risk_report.md)

## Responsible Use

This tool analyzes policy files. It does not connect to AWS or modify cloud resources.
