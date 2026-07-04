from __future__ import annotations

import argparse
from pathlib import Path

from .core import analyze_policy, load_policy, risk_score, write_report


ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze AWS IAM policies for least-privilege risks.")
    parser.add_argument("--policy", default=str(ROOT / "sample_data" / "risky_policy.json"))
    parser.add_argument("--out", default="iam_risk_report.md")
    args = parser.parse_args()

    findings = analyze_policy(load_policy(args.policy), resource=args.policy)
    write_report(findings, args.out)
    print(f"Findings: {len(findings)}")
    print(f"Risk score: {risk_score(findings)}/100")
    print(f"Report: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
