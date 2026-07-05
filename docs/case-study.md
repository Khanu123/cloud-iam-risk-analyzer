# Case Study: Reviewing IAM Policy Risk

## Scenario

A cloud team needs a quick way to review IAM policy JSON before it is merged into infrastructure-as-code. The goal is not to replace AWS Access Analyzer, but to catch obvious least-privilege problems early.

## What The Tool Detects

- wildcard administrative actions
- wildcard resource scope
- sensitive actions without conditions
- `iam:PassRole` on all resources
- public principals
- missing MFA conditions on sensitive actions

## Why This Matters

Overly broad IAM is one of the fastest ways for a small mistake to become a major cloud incident. Public trust policies and broad `PassRole` permissions can allow privilege escalation if combined with another weakness.

## Design Choice

The project analyzes local JSON only. That makes it safe for portfolio review and easy to run in CI before policies reach a real AWS account.

## Production Improvements

- Support Terraform plan parsing.
- Add AWS Access Analyzer integration.
- Add policy-diff review for pull requests.
- Add organization-specific approved role patterns.
- Export SARIF for GitHub code scanning.
