# AWS Security Hub + GuardDuty + Config with auto-remediation

Terraform and Lambda that turn on AWS native security services and automatically fix two high-risk finding types.

```
Security Hub / GuardDuty -> EventBridge -> Lambda (remediate.py) -> S3 / EC2 / SNS
```

| Finding | Action |
|---|---|
| S3 bucket public (HIGH/CRITICAL) | Enable all four S3 Block Public Access settings |
| Security group open to 0.0.0.0/0 or ::/0 on 22/3389/all traffic | Revoke only the offending rules |
| GuardDuty severity >= 7 | Publish to SNS topic (optional e-mail) |

## Safe by default
`dry_run = true`: the Lambda only logs what it would change. Set `-var dry_run=false` after you reviewed the logs.
AWS Config is off by default (`enable_config = false`) because it is the main cost driver.

## Use
```bash
cd terraform && terraform init && terraform apply -var alert_email=you@example.com
```
Tear down: `terraform destroy` (also disable Security Hub standards you no longer want).

## Tests
```bash
pip install pytest && pytest -q
```
Unit tests use mocked boto3 clients (no AWS needed): rule matching, dry-run, live mode, routing.

## Evidence to capture after deploy (before/after)
1. Create a test SG with port 22 open to the world, show the Security Hub finding.
2. Run with `dry_run=true`, screenshot the Lambda log line "would_revoke".
3. Run with `dry_run=false`, show the rule removed and the finding resolved.
See `docs/COST.md` for the estimate.

## Evidence
Real output from one deployed run (dry-run Lambda log, finding, how the finding was produced): [evidence/README.md](evidence/README.md).
