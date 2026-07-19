# IAM Risk Report

Risk score: **100/100**

Findings: **12**

| Severity | Rule | Finding | Resource | SLA | Recommendation |
| --- | --- | --- | --- | --- | --- |
| CRITICAL | IAM-004 | iam:PassRole allowed on all resources | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[0] | 24 hours | Restrict PassRole to specific roles and trusted services. |
| CRITICAL | IAM-005 | Public principal allowed | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[2] | 24 hours | Avoid public principals except for intentional, tightly scoped public resources. |
| HIGH | IAM-001 | Wildcard administrative action | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[0] | 24-72 hours | Replace wildcard actions with least-privilege service actions. |
| HIGH | IAM-003 | Sensitive permissions without conditions | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[0] | 24-72 hours | Add MFA, source IP, principal, or tag-based conditions for sensitive permissions. |
| HIGH | IAM-003 | Sensitive permissions without conditions | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[1] | 24-72 hours | Add MFA, source IP, principal, or tag-based conditions for sensitive permissions. |
| HIGH | IAM-003 | Sensitive permissions without conditions | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[2] | 24-72 hours | Add MFA, source IP, principal, or tag-based conditions for sensitive permissions. |
| MEDIUM | IAM-002 | Wildcard resource scope | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[0] | 7 days | Scope resources to specific ARNs where the AWS service supports it. |
| MEDIUM | IAM-002 | Wildcard resource scope | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[1] | 7 days | Scope resources to specific ARNs where the AWS service supports it. |
| MEDIUM | IAM-002 | Wildcard resource scope | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[2] | 7 days | Scope resources to specific ARNs where the AWS service supports it. |
| MEDIUM | IAM-006 | Sensitive actions do not require MFA | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[0] | 14 days | Require MFA for privileged console or role-assumption paths where possible. |
| MEDIUM | IAM-006 | Sensitive actions do not require MFA | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[1] | 14 days | Require MFA for privileged console or role-assumption paths where possible. |
| MEDIUM | IAM-006 | Sensitive actions do not require MFA | C:\Users\umarg\OneDrive\Dokumente\Raffle\.codex_project_reviews\cloud-iam-risk-analyzer\sample_data\risky_policy.json:Statement[2] | 14 days | Require MFA for privileged console or role-assumption paths where possible. |
