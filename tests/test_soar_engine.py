import importlib.util
import json
import unittest

spec = importlib.util.spec_from_file_location(
    "soar_engine", "lambda/soar_engine.py"
)
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class FakeIAM:
    def __init__(self):
        self.policy = None
        self.updated = []

    def put_user_policy(self, **kwargs):
        self.policy = json.loads(kwargs["PolicyDocument"])

    def list_access_keys(self, **kwargs):
        return {"AccessKeyMetadata": [
            {"AccessKeyId": "TESTKEY1", "Status": "Active"},
            {"AccessKeyId": "TESTKEY2", "Status": "Inactive"}
        ]}

    def update_access_key(self, **kwargs):
        self.updated.append(kwargs["AccessKeyId"])


class FakeEC2:
    def __init__(self):
        self.revoked = []

    def describe_security_groups(self, **kwargs):
        return {"SecurityGroups": [{
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }]
        }]}

    def revoke_security_group_ingress(self, **kwargs):
        self.revoked.append(kwargs)


class FakeS3:
    def put_object(self, **kwargs):
        self.record = json.loads(kwargs["Body"])


class SOARTests(unittest.TestCase):

    def test_playbook_identification(self):
        self.assertEqual(
            engine.identify_playbook(
                {"type": "UnauthorizedAccess:IAMUser"}
            ),
            "IAM_USER_CONTAINMENT"
        )

    def test_asff_finding_normalization(self):
        event = {
            "detail": {
                "Findings": [{
                    "Type": "Recon:EC2/PortProbeUnprotectedPort",
                    "Severity": {"Label": "HIGH"},
                    "Region": "eu-west-1",
                    "AwsAccountId": "111111111111",
                    "Resources": [{
                        "Id": "arn:aws:ec2:eu-west-1:111111111111:security-group/sg-test"
                    }]
                }]
            }
        }

        finding = engine.normalize_finding(event)

        self.assertEqual(
            finding["type"],
            "Recon:EC2/PortProbeUnprotectedPort"
        )
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["region"], "eu-west-1")
        self.assertEqual(finding["account"], "111111111111")
        self.assertEqual(finding["resource"], "sg-test")

    def test_iam_containment(self):
        client = FakeIAM()
        result = engine.remediate_iam_user(client, "test-user")
        self.assertEqual(client.policy["Statement"][0]["Effect"], "Deny")
        self.assertEqual(client.updated, ["TESTKEY1"])
        self.assertEqual(result["status"], "REMEDIATED")

    def test_ec2_remediation(self):
        client = FakeEC2()
        result = engine.remediate_ec2_security_group(client, "sg-test")
        self.assertEqual(len(client.revoked), 1)
        self.assertEqual(result["status"], "REMEDIATED")

    def test_audit_logging(self):
        client = FakeS3()
        result = engine.store_audit_record(
            client, "test-bucket", {"type": "test"}, {"status": "REMEDIATED"}
        )
        self.assertEqual(result["status"], "STORED")
        self.assertIn("audit_id", client.record)






class SafetyControlTests(unittest.TestCase):

    def test_remediation_safety_controls(self):
        self.assertTrue(engine.is_safe_to_remediate({
            "severity": "HIGH", "resource": "sg-test"
        }))
        self.assertTrue(engine.is_safe_to_remediate({
            "severity": "CRITICAL", "resource": "sg-test"
        }))
        self.assertFalse(engine.is_safe_to_remediate({
            "severity": "MEDIUM", "resource": "sg-test"
        }))
        self.assertFalse(engine.is_safe_to_remediate({
            "severity": "HIGH", "resource": "Unknown"
        }))


if __name__ == "__main__":
    unittest.main()
