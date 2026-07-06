# Roadmap: Cloud IAM Risk Analyzer

This roadmap tracks realistic next improvements for the project. It is intentionally practical and focused on defensive security workflows.

## Planned Improvements

- [ ] Add batch scanning for policy folders
- [ ] Add Terraform/IaC input support
- [ ] Add SARIF output for GitHub code scanning
- [ ] Add service-specific exceptions for AWS actions that require Resource=*

## Maintenance Approach

- Keep sample data safe and synthetic.
- Add tests with each new feature.
- Keep reports readable for junior analyst and stakeholder review.
- Prefer clear defensive use cases over offensive automation.
