# Interview Notes

## 30-Second Explanation

Cloud IAM Risk Analyzer reviews AWS IAM policy JSON for least-privilege risks such as wildcard permissions, public principals, risky `iam:PassRole`, and sensitive permissions without MFA or other conditions.

## Why I Built It

I wanted a cloud-security project that shows practical IAM thinking, not just generic scanning. IAM mistakes are common and high-impact.

## Tradeoffs

- Static analysis cannot prove exploitability.
- Some AWS actions require `Resource=*`, so findings need analyst context.
- Public principals can be valid for intentionally public resources, but they should be reviewed carefully.

## How I Would Improve It

- Add Terraform support.
- Add SARIF output.
- Add service-specific exceptions.
- Integrate with pull request comments.
