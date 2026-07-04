# Cloud IAM Risk Analyzer

Cloud IAM Risk Analyzer reviews AWS IAM policy JSON and flags risky permission patterns such as wildcard actions, wildcard resources, sensitive permissions without conditions, and dangerous `iam:PassRole` usage.

## Why Employers Like This

Cloud security teams care deeply about least privilege. This project shows that you understand IAM risk, policy structure, and practical remediation.

## Features

- Parses AWS IAM policy JSON.
- Detects wildcard administrative permissions.
- Detects broad resource scope.
- Flags sensitive actions without conditions.
- Highlights `iam:PassRole` risk.
- Generates a Markdown risk report.
- Includes tests and sample data.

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
- Python JSON processing
- Security reporting

## Responsible Use

This tool analyzes policy files. It does not connect to AWS or modify cloud resources.
