import unittest
import tempfile
from pathlib import Path

from cloud_iam_risk_analyzer.core import analyze_policy, risk_score, write_report


class IamAnalyzerTests(unittest.TestCase):
    def test_passrole_wildcard_is_critical(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}

        findings = analyze_policy(policy)

        self.assertTrue(any(finding.rule_id == "IAM-004" for finding in findings))

    def test_risk_score_is_capped(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}

        self.assertLessEqual(risk_score(analyze_policy(policy)), 100)

    def test_public_principal_is_critical(self):
        policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Resource": "*"}]}

        findings = analyze_policy(policy)

        self.assertTrue(any(finding.rule_id == "IAM-005" for finding in findings))

    def test_mfa_condition_avoids_mfa_finding(self):
        policy = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "iam:CreateUser",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                }
            ]
        }

        findings = analyze_policy(policy)

        self.assertFalse(any(finding.rule_id == "IAM-006" for finding in findings))

    def test_allow_notaction_is_flagged_as_broad_access(self):
        policy = {"Statement": [{"Effect": "Allow", "NotAction": "iam:DeleteUser", "Resource": "*"}]}
        finding = next(item for item in analyze_policy(policy) if item.rule_id == "IAM-007")
        self.assertEqual(finding.severity, "critical")

    def test_allow_notresource_is_flagged(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::logs/*"}]}
        self.assertTrue(any(item.rule_id == "IAM-008" for item in analyze_policy(policy)))

    def test_deny_statement_does_not_create_allow_findings(self):
        policy = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Principal": "*"}]}
        self.assertEqual(analyze_policy(policy), [])

    def test_passrole_with_scoped_resource_is_not_critical(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "IAM:PassRole", "Resource": "arn:aws:iam::111122223333:role/deploy"}]}
        self.assertFalse(any(item.rule_id == "IAM-004" for item in analyze_policy(policy)))

    def test_external_id_suppresses_account_root_trust_warning(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Resource": "*", "Condition": {"StringEquals": {"sts:ExternalId": "vendor-123"}}}]}
        self.assertFalse(any(item.rule_id == "IAM-009" for item in analyze_policy(policy)))

    def test_report_has_score_count_and_remediation(self):
        findings = analyze_policy({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nested" / "report.md"
            write_report(findings, path)
            report = path.read_text(encoding="utf-8")
        self.assertIn("Risk score", report)
        self.assertIn("Findings:", report)
        self.assertIn("least-privilege", report)


if __name__ == "__main__":
    unittest.main()
