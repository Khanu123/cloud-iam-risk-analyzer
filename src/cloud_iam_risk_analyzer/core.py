from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    resource: str
    evidence: str
    recommendation: str


def load_policy(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def analyze_policy(policy: dict[str, Any], resource: str = "policy") -> list[Finding]:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    findings: list[Finding] = []
    for index, statement in enumerate(statements):
        if statement.get("Effect") != "Allow":
            continue
        actions = _as_list(statement.get("Action", []))
        resources = _as_list(statement.get("Resource", []))
        conditions = statement.get("Condition", {})
        label = f"{resource}:Statement[{index}]"

        if "*" in actions or any(action.endswith(":*") for action in actions):
            findings.append(
                Finding(
                    "IAM-001",
                    "high",
                    "Wildcard administrative action",
                    label,
                    f"Action={actions}",
                    "Replace wildcard actions with least-privilege service actions.",
                )
            )

        if "*" in resources:
            findings.append(
                Finding(
                    "IAM-002",
                    "medium",
                    "Wildcard resource scope",
                    label,
                    "Resource=*",
                    "Scope resources to specific ARNs where the AWS service supports it.",
                )
            )

        if _contains_sensitive_actions(actions) and not conditions:
            findings.append(
                Finding(
                    "IAM-003",
                    "high",
                    "Sensitive permissions without conditions",
                    label,
                    f"Action={actions}",
                    "Add MFA, source IP, principal, or tag-based conditions for sensitive permissions.",
                )
            )

        if _allows_passrole(actions) and "*" in resources:
            findings.append(
                Finding(
                    "IAM-004",
                    "critical",
                    "iam:PassRole allowed on all resources",
                    label,
                    "iam:PassRole with Resource=*",
                    "Restrict PassRole to specific roles and trusted services.",
                )
            )

    return findings


def risk_score(findings: list[Finding]) -> int:
    weights = {"critical": 40, "high": 25, "medium": 12, "low": 5}
    return min(sum(weights.get(finding.severity, 0) for finding in findings), 100)


def write_report(findings: list[Finding], path: str | Path) -> None:
    rows = "\n".join(
        f"| {finding.severity.upper()} | {finding.rule_id} | {finding.title} | {finding.resource} | {finding.recommendation} |"
        for finding in findings
    )
    report = f"""# IAM Risk Report

Risk score: **{risk_score(findings)}/100**

| Severity | Rule | Finding | Resource | Recommendation |
| --- | --- | --- | --- | --- |
{rows or '| - | - | No findings | - | - |'}
"""
    Path(path).write_text(report, encoding="utf-8")


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _contains_sensitive_actions(actions: list[str]) -> bool:
    sensitive = ("iam:", "kms:", "secretsmanager:", "sts:AssumeRole", "organizations:")
    return any(action == "*" or action.startswith(sensitive) for action in actions)


def _allows_passrole(actions: list[str]) -> bool:
    return "*" in actions or "iam:*" in actions or "iam:PassRole" in actions
