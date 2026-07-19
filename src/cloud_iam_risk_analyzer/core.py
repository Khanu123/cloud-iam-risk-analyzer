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
    remediation_sla: str


def load_policy(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def analyze_policy(policy: dict[str, Any], resource: str = "policy") -> list[Finding]:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise ValueError("IAM policy Statement must be an object or array.")

    findings: list[Finding] = []
    for index, statement in enumerate(statements):
        if statement.get("Effect") != "Allow":
            continue
        actions = _as_list(statement.get("Action", []))
        resources = _as_list(statement.get("Resource", []))
        not_actions = _as_list(statement.get("NotAction", [])) if "NotAction" in statement else []
        not_resources = _as_list(statement.get("NotResource", [])) if "NotResource" in statement else []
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
                    "24-72 hours",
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
                    "7 days",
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
                    "24-72 hours",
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
                    "24 hours",
                )
            )

        principal = statement.get("Principal")
        if _is_public_principal(principal):
            findings.append(
                Finding(
                    "IAM-005",
                    "critical",
                    "Public principal allowed",
                    label,
                    f"Principal={principal}",
                    "Avoid public principals except for intentional, tightly scoped public resources.",
                    "24 hours",
                )
            )

        if _contains_sensitive_actions(actions) and not _requires_mfa(conditions):
            findings.append(
                Finding(
                    "IAM-006",
                    "medium",
                    "Sensitive actions do not require MFA",
                    label,
                    f"Condition={conditions or '{}'}",
                    "Require MFA for privileged console or role-assumption paths where possible.",
                    "14 days",
                )
            )

        if not_actions:
            severity = "critical" if "*" in resources else "high"
            findings.append(
                Finding(
                    "IAM-007",
                    severity,
                    "Broad Allow policy uses NotAction",
                    label,
                    f"NotAction={not_actions}; Resource={resources}",
                    "Replace Allow/NotAction with an explicit allow-list of required actions.",
                    "24 hours" if severity == "critical" else "24-72 hours",
                )
            )

        if not_resources:
            findings.append(
                Finding(
                    "IAM-008",
                    "high",
                    "Broad Allow policy uses NotResource",
                    label,
                    f"Action={actions}; NotResource={not_resources}",
                    "Replace NotResource with explicitly scoped resource ARNs.",
                    "24-72 hours",
                )
            )

        if _has_account_root_principal(principal) and not _has_external_id(conditions):
            findings.append(
                Finding(
                    "IAM-009",
                    "medium",
                    "Account-root trust lacks an ExternalId condition",
                    label,
                    f"Principal={principal}",
                    "Validate the trusted account and require sts:ExternalId for third-party role assumption.",
                    "14 days",
                )
            )

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda item: (severity_order.get(item.severity, 9), item.rule_id, item.resource))


def risk_score(findings: list[Finding]) -> int:
    weights = {"critical": 40, "high": 25, "medium": 12, "low": 5}
    return min(sum(weights.get(finding.severity, 0) for finding in findings), 100)


def write_report(findings: list[Finding], path: str | Path) -> None:
    rows = "\n".join(
        f"| {finding.severity.upper()} | {finding.rule_id} | {finding.title} | {finding.resource} | "
        f"{finding.remediation_sla} | {finding.recommendation} |"
        for finding in findings
    )
    report = f"""# IAM Risk Report

Risk score: **{risk_score(findings)}/100**

Findings: **{len(findings)}**

| Severity | Rule | Finding | Resource | SLA | Recommendation |
| --- | --- | --- | --- | --- | --- |
{rows or '| - | - | No findings | - | - | - |'}
"""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(report, encoding="utf-8")


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _contains_sensitive_actions(actions: list[str]) -> bool:
    sensitive = ("iam:", "kms:", "secretsmanager:", "sts:assumerole", "organizations:")
    return any(action == "*" or action.lower().startswith(sensitive) for action in actions)


def _allows_passrole(actions: list[str]) -> bool:
    normalized = {action.lower() for action in actions}
    return "*" in normalized or "iam:*" in normalized or "iam:passrole" in normalized


def _is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(value == "*" or (isinstance(value, list) and "*" in value) for value in principal.values())
    return False


def _requires_mfa(conditions: dict[str, Any]) -> bool:
    serialized = json.dumps(conditions).lower()
    return "aws:multifactorauthpresent" in serialized and "true" in serialized


def _has_account_root_principal(principal: Any) -> bool:
    values: list[str] = []
    if isinstance(principal, str):
        values = [principal]
    elif isinstance(principal, dict):
        for value in principal.values():
            values.extend(_as_list(value))
    return any(value.startswith("arn:aws:iam::") and value.endswith(":root") for value in values)


def _has_external_id(conditions: dict[str, Any]) -> bool:
    return "sts:externalid" in json.dumps(conditions).lower()
