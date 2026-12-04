import os, sys
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))
import remediate as r

SG = {"IpPermissions": [
    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}

def test_open_admin_rules_finds_ssh_and_all_traffic_only():
    bad = r.open_admin_rules(SG)
    assert len(bad) == 2
    assert bad[0]["FromPort"] == 22 and bad[1]["IpProtocol"] == "-1"

def test_private_ssh_and_https_are_left_alone():
    sg = {"IpPermissions": [SG["IpPermissions"][1], SG["IpPermissions"][2]]}
    assert r.open_admin_rules(sg) == []

def test_dry_run_changes_nothing():
    ec2 = mock.Mock(); ec2.describe_security_groups.return_value = {"SecurityGroups": [SG]}
    with mock.patch.object(r, "DRY_RUN", True):
        out = r.remediate_open_sg(ec2, "sg-1")
    assert out["action"] == "would_revoke"; ec2.revoke_security_group_ingress.assert_not_called()

def test_live_revokes_only_bad_rules():
    ec2 = mock.Mock(); ec2.describe_security_groups.return_value = {"SecurityGroups": [SG]}
    with mock.patch.object(r, "DRY_RUN", False):
        out = r.remediate_open_sg(ec2, "sg-1")
    assert out["action"] == "revoked"
    assert len(ec2.revoke_security_group_ingress.call_args.kwargs["IpPermissions"]) == 2

def test_s3_block_public():
    s3 = mock.Mock()
    with mock.patch.object(r, "DRY_RUN", False):
        out = r.remediate_s3_public(s3, "b")
    assert out["action"] == "blocked_public_access"
    assert s3.put_public_access_block.call_args.kwargs["PublicAccessBlockConfiguration"]["BlockPublicPolicy"]

def test_handler_routes_securityhub_finding():
    ev = {"source": "aws.securityhub", "detail": {"findings": [{"Resources": [
        {"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::my-bucket"}]}]}}
    with mock.patch.object(r, "_clients", return_value=(mock.Mock(), mock.Mock(), mock.Mock())), \
         mock.patch.object(r, "DRY_RUN", True):
        out = r.handler(ev)
    assert out["results"][0]["bucket"] == "my-bucket"

def test_bucket_name_from_arn():
    assert r.bucket_name_from_arn("arn:aws:s3:::abc/key") == "abc"
