# Cost estimate (us-east-1, rough, check the AWS pricing pages)
- Security Hub: 30-day free trial, then per finding/check ingested (low for one small account).
- GuardDuty: 30-day free trial, then usage based (a near-empty account is typically cents to low dollars per month).
- AWS Config (optional): about 0.003 USD per configuration item recorded; limited to S3 buckets and security groups here.
- Lambda, EventBridge, SNS: effectively free at this volume.
Expect roughly 1-5 USD per month after the trials. Run `terraform destroy` when the evidence is captured.
