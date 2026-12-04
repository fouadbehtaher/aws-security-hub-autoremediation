"""Auto-remediation handlers for Security Hub / GuardDuty findings (EventBridge -> Lambda).

Handlers are idempotent and log every action. DRY_RUN=true (default) only logs what would change.
"""
import json
import logging
import os

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
ADMIN_PORTS = {22, 3389}
WORLD = {"0.0.0.0/0", "::/0"}


def _clients():
    return boto3.client("s3"), boto3.client("ec2"), boto3.client("sns")


def bucket_name_from_arn(arn):
    return arn.split(":::", 1)[1].split("/")[0]


def remediate_s3_public(s3, bucket):
    cfg = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
           "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
    if DRY_RUN:
        return {"action": "would_block_public_access", "bucket": bucket}
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=cfg)
    return {"action": "blocked_public_access", "bucket": bucket}


def open_admin_rules(sg):
    """Return the ingress permissions of a security group that expose admin ports to the world."""
    bad = []
    for p in sg.get("IpPermissions", []):
        lo, hi = p.get("FromPort"), p.get("ToPort")
        if p.get("IpProtocol") == "-1":
            covers = True
        elif lo is None or hi is None:
            covers = False
        else:
            covers = any(lo <= port <= hi for port in ADMIN_PORTS)
        if not covers:
            continue
        v4 = [r for r in p.get("IpRanges", []) if r.get("CidrIp") in WORLD]
        v6 = [r for r in p.get("Ipv6Ranges", []) if r.get("CidrIpv6") in WORLD]
        if v4 or v6:
            item = {k: p[k] for k in ("IpProtocol", "FromPort", "ToPort") if k in p}
            if v4:
                item["IpRanges"] = v4
            if v6:
                item["Ipv6Ranges"] = v6
            bad.append(item)
    return bad


def remediate_open_sg(ec2, sg_id):
    sg = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    bad = open_admin_rules(sg)
    if not bad:
        return {"action": "none_needed", "sg": sg_id}
    if DRY_RUN:
        return {"action": "would_revoke", "sg": sg_id, "rules": bad}
    ec2.revoke_security_group_ingress(GroupId=sg_id, IpPermissions=bad)
    return {"action": "revoked", "sg": sg_id, "rules": bad}


def handler(event, context=None):
    s3, ec2, sns = _clients()
    results = []
    detail = event.get("detail", {})
    source = event.get("source")
    if source == "aws.guardduty":
        if detail.get("severity", 0) >= 7 and os.environ.get("TOPIC_ARN"):
            if not DRY_RUN:
                sns.publish(TopicArn=os.environ["TOPIC_ARN"], Subject="GuardDuty high severity",
                            Message=json.dumps({"type": detail.get("type"), "id": detail.get("id")}))
            results.append({"action": "notified", "type": detail.get("type")})
    else:
        for f in detail.get("findings", []):
            for res in f.get("Resources", []):
                rtype, rid = res.get("Type"), res.get("Id", "")
                if rtype == "AwsS3Bucket":
                    results.append(remediate_s3_public(s3, bucket_name_from_arn(rid)))
                elif rtype == "AwsEc2SecurityGroup":
                    results.append(remediate_open_sg(ec2, rid.split("/")[-1]))
    log.info(json.dumps({"dry_run": DRY_RUN, "results": results}))
    return {"dry_run": DRY_RUN, "results": results}
