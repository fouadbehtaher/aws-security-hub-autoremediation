# Evidence: one real run (2026-12-04, us-east-1)

Deployed with `terraform apply -var enable_config=true -var dry_run=true` (Security Hub, GuardDuty, Config recorder for S3 and security groups, EventBridge rules, remediation Lambda, SNS topic).
I created a temporary security group with port 22 open to 0.0.0.0/0 in the default VPC.

What happened:
1. The Security Hub finding for that security group (HIGH, NEW) is in `securityhub-finding.json`.
   Honest note: the Config-based control check did not produce a finding for the new group within about 5 minutes (the standards subscription still showed `NO_AVAILABLE_CONFIGURATION_RECORDER` because the recorder was created after it). So I sent the finding with `aws securityhub batch-import-findings` in the same format a control would use (generator `evidence-lab-manual`). Everything after that is the real pipeline.
2. EventBridge matched it and invoked `sec-auto-remediate` once. The log line is in `lambda-log-dry-run.txt`: `would_revoke` for port 22 on 0.0.0.0/0.
3. Because `dry_run=true`, the group was not changed: `sg-ingress-after-dry-run.json` still shows the open rule.
Not run: the `dry_run=false` revoke step. Unit tests in `tests/` cover it.
Everything was destroyed afterwards (see run summary in the parent repo history).
Redactions: account ID replaced with `<ACCOUNT_ID>`.
