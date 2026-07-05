import unittest

from cloud_iam_risk_analyzer.core import analyze_policy, risk_score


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


if __name__ == "__main__":
    unittest.main()
