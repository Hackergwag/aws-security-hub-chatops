def identify_playbook(finding):
    finding_type = finding.get("type", "")

    if finding_type == "UnauthorizedAccess:IAMUser":
        return "IAM_USER_CONTAINMENT"

    if finding_type == "Recon:EC2/PortProbeUnprotectedPort":
        return "EC2_SECURITY_GROUP_REMEDIATION"

    return "UNSUPPORTED_FINDING"


def process_finding(finding):
    playbook = identify_playbook(finding)

    return {
        "project": "AWS Security Hub ChatOps",
        "finding": finding.get("type", "Unknown"),
        "severity": finding.get("severity", "UNKNOWN"),
        "region": finding.get("region", "Unknown"),
        "resource": finding.get("resource", "Unknown"),
        "playbook": playbook,
        "status": "IDENTIFIED" if playbook != "UNSUPPORTED_FINDING" else "IGNORED"
    }


def remediate_iam_user(iam_client, username):
    deny_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*"
            }
        ]
    }

    iam_client.put_user_policy(
        UserName=username,
        PolicyName="SOAR-DenyAll",
        PolicyDocument=__import__("json").dumps(deny_policy)
    )

    keys = iam_client.list_access_keys(UserName=username)

    deactivated_keys = []

    for key in keys.get("AccessKeyMetadata", []):
        if key["Status"] == "Active":
            iam_client.update_access_key(
                UserName=username,
                AccessKeyId=key["AccessKeyId"],
                Status="Inactive"
            )
            deactivated_keys.append(key["AccessKeyId"])

    return {
        "username": username,
        "policy": "SOAR-DenyAll",
        "deactivated_access_keys": deactivated_keys,
        "status": "REMEDIATED"
    }


def remediate_ec2_security_group(ec2_client, security_group_id):
    response = ec2_client.describe_security_groups(
        GroupIds=[security_group_id]
    )

    revoked_rules = []

    for group in response.get("SecurityGroups", []):
        for permission in group.get("IpPermissions", []):
            public_ranges = [
                ip_range for ip_range in permission.get("IpRanges", [])
                if ip_range.get("CidrIp") == "0.0.0.0/0"
            ]

            if public_ranges:
                revoke_permission = {
                    "IpProtocol": permission["IpProtocol"],
                    "IpRanges": public_ranges
                }

                if "FromPort" in permission:
                    revoke_permission["FromPort"] = permission["FromPort"]

                if "ToPort" in permission:
                    revoke_permission["ToPort"] = permission["ToPort"]

                ec2_client.revoke_security_group_ingress(
                    GroupId=security_group_id,
                    IpPermissions=[revoke_permission]
                )

                revoked_rules.extend(public_ranges)

    return {
        "security_group_id": security_group_id,
        "revoked_public_rules": revoked_rules,
        "status": "REMEDIATED" if revoked_rules else "NO_PUBLIC_RULES_FOUND"
    }


def store_audit_record(s3_client, bucket_name, finding, remediation_result):
    import json
    import uuid
    from datetime import datetime, timezone

    timestamp = datetime.now(timezone.utc).isoformat()

    audit_record = {
        "audit_id": str(uuid.uuid4()),
        "timestamp": timestamp,
        "finding": finding,
        "remediation_result": remediation_result
    }

    object_key = f"soar-audit/{timestamp[:10]}/{audit_record['audit_id']}.json"

    s3_client.put_object(
        Bucket=bucket_name,
        Key=object_key,
        Body=json.dumps(audit_record, indent=2),
        ContentType="application/json"
    )

    return {
        "audit_id": audit_record["audit_id"],
        "object_key": object_key,
        "status": "STORED"
    }
def normalize_finding(event):
    finding = event.get("detail", event)

    findings = finding.get("findings") or finding.get("Findings")
    if findings:
        finding = findings[0]

    resources = finding.get("Resources", [])
    resource = finding.get("resource", "Unknown")

    if resources:
        resource = resources[0].get("Id", resource)
        if ":security-group/" in resource:
            resource = resource.rsplit("/", 1)[-1]

    severity = finding.get("severity", "UNKNOWN")
    if isinstance(finding.get("Severity"), dict):
        severity = finding["Severity"].get("Label", severity)

    return {
        "type": finding.get("Type", finding.get("type", "")),
        "severity": severity,
        "region": finding.get("Region", finding.get("region", "eu-west-1")),
        "resource": resource,
        "account": finding.get("AwsAccountId", "Unknown"),
        "description": finding.get("Description", finding.get("description", ""))
    }


def is_safe_to_remediate(finding):
    severity = str(finding.get("severity", "")).upper()
    resource = finding.get("resource", "")

    return (
        severity in ("HIGH", "CRITICAL")
        and resource not in ("", "Unknown", None)
    )
