import json
import os
import boto3
import requests

from soar_engine import (
    normalize_finding,
    identify_playbook,
    is_safe_to_remediate,
    remediate_iam_user,
    remediate_ec2_security_group,
    store_audit_record
)


def lambda_handler(event, context=None):
    finding = normalize_finding(event)

    if not is_safe_to_remediate(finding):
        result = {
            "playbook": "SAFETY_CHECK",
            "status": "BLOCKED",
            "reason": "Severity must be HIGH or CRITICAL and resource must be identified"
        }
        print(json.dumps(result))
        return result

    playbook = identify_playbook(finding)

    endpoint = os.environ["LOCALSTACK_ENDPOINT"]
    region = finding.get("region", "eu-west-1")

    result = {"playbook": playbook}

    if playbook == "IAM_USER_CONTAINMENT":
        iam = boto3.client("iam", endpoint_url=endpoint, region_name=region)
        result["remediation"] = remediate_iam_user(iam, finding["resource"])

    elif playbook == "EC2_SECURITY_GROUP_REMEDIATION":
        ec2 = boto3.client("ec2", endpoint_url=endpoint, region_name=region)
        result["remediation"] = remediate_ec2_security_group(
            ec2, finding["resource"]
        )

    else:
        result["status"] = "IGNORED"
        print(json.dumps(result))
        return result

    s3 = boto3.client("s3", endpoint_url=endpoint, region_name=region)
    result["audit"] = store_audit_record(
        s3, os.environ["AUDIT_BUCKET"], finding, result["remediation"]
    )

    print(json.dumps(result, indent=2))

    webhook = os.environ.get("SLACK_WEBHOOK_URL")
    if webhook:
        response = requests.post(
            webhook, json={"text": json.dumps(result)}, timeout=10
        )
        response.raise_for_status()

    return result
