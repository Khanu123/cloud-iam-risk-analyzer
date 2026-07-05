# IAM Risk Report

Risk score: **100/100**

| Severity | Rule | Finding | Resource | SLA | Recommendation |
| --- | --- | --- | --- | --- | --- |
| HIGH | IAM-001 | Wildcard administrative action | sample_data/risky_policy.json:Statement[0] | 24-72 hours | Replace wildcard actions with least-privilege service actions. |
| MEDIUM | IAM-002 | Wildcard resource scope | sample_data/risky_policy.json:Statement[0] | 7 days | Scope resources to specific ARNs where the AWS service supports it. |
| HIGH | IAM-003 | Sensitive permissions without conditions | sample_data/risky_policy.json:Statement[0] | 24-72 hours | Add MFA, source IP, principal, or tag-based conditions for sensitive permissions. |
| CRITICAL | IAM-004 | iam:PassRole allowed on all resources | sample_data/risky_policy.json:Statement[0] | 24 hours | Restrict PassRole to specific roles and trusted services. |
| CRITICAL | IAM-005 | Public principal allowed | sample_data/risky_policy.json:Statement[2] | 24 hours | Avoid public principals except for intentional, tightly scoped public resources. |
