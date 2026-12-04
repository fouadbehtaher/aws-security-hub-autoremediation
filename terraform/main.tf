terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}
provider "aws" { region = var.region }

variable "region" { default = "us-east-1" }
variable "dry_run" {
  description = "Lambda only logs planned changes when true"
  default     = true
}
variable "enable_config" {
  description = "AWS Config recorder is the main cost driver; keep off to stay near free tier"
  default     = false
}
variable "alert_email" {
  description = "Optional e-mail for high severity GuardDuty alerts"
  default     = ""
}

data "aws_caller_identity" "me" {}

resource "aws_securityhub_account" "this" {
  enable_default_standards = false
}
resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}
resource "aws_guardduty_detector" "this" { enable = true }

resource "aws_sns_topic" "alerts" { name = "sec-alerts" }
resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# optional AWS Config (cost: per configuration item)
resource "aws_s3_bucket" "config" {
  count         = var.enable_config ? 1 : 0
  bucket        = "config-${data.aws_caller_identity.me.account_id}-${var.region}"
  force_destroy = true
}
resource "aws_iam_role" "config" {
  count = var.enable_config ? 1 : 0
  name  = "sec-config-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role_policy_attachment" "config" {
  count      = var.enable_config ? 1 : 0
  role       = aws_iam_role.config[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}
resource "aws_iam_role_policy" "config_s3" {
  count = var.enable_config ? 1 : 0
  role  = aws_iam_role.config[0].id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = ["s3:PutObject", "s3:GetBucketAcl"],
    Resource = [aws_s3_bucket.config[0].arn, "${aws_s3_bucket.config[0].arn}/*"] }] })
}
resource "aws_config_configuration_recorder" "this" {
  count    = var.enable_config ? 1 : 0
  name     = "default"
  role_arn = aws_iam_role.config[0].arn
  recording_group {
    all_supported  = false
    resource_types = ["AWS::S3::Bucket", "AWS::EC2::SecurityGroup"]
  }
}
resource "aws_config_delivery_channel" "this" {
  count          = var.enable_config ? 1 : 0
  name           = "default"
  s3_bucket_name = aws_s3_bucket.config[0].bucket
  depends_on     = [aws_config_configuration_recorder.this]
}
resource "aws_config_configuration_recorder_status" "this" {
  count      = var.enable_config ? 1 : 0
  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

# remediation Lambda
data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda"
  output_path = "${path.module}/remediate.zip"
}
resource "aws_iam_role" "lambda" {
  name = "sec-remediation-lambda"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role_policy" "lambda" {
  role = aws_iam_role.lambda.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], Resource = "*" },
    { Effect = "Allow", Action = ["s3:PutBucketPublicAccessBlock"], Resource = "arn:aws:s3:::*" },
    { Effect = "Allow", Action = ["ec2:DescribeSecurityGroups", "ec2:RevokeSecurityGroupIngress"], Resource = "*" },
    { Effect = "Allow", Action = ["sns:Publish"], Resource = aws_sns_topic.alerts.arn }] })
}
resource "aws_lambda_function" "remediate" {
  function_name    = "sec-auto-remediate"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "remediate.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 30
  environment { variables = { DRY_RUN = tostring(var.dry_run), TOPIC_ARN = aws_sns_topic.alerts.arn } }
}

resource "aws_cloudwatch_event_rule" "securityhub" {
  name = "sec-securityhub-findings"
  event_pattern = jsonencode({
    source = ["aws.securityhub"], "detail-type" = ["Security Hub Findings - Imported"],
    detail = { findings = { Severity = { Label = ["HIGH", "CRITICAL"] }, Workflow = { Status = ["NEW"] },
      Resources = { Type = ["AwsS3Bucket", "AwsEc2SecurityGroup"] } } } })
}
resource "aws_cloudwatch_event_rule" "guardduty" {
  name          = "sec-guardduty-high"
  event_pattern = jsonencode({ source = ["aws.guardduty"], "detail-type" = ["GuardDuty Finding"], detail = { severity = [{ numeric = [">=", 7] }] } })
}
resource "aws_cloudwatch_event_target" "securityhub" {
  rule = aws_cloudwatch_event_rule.securityhub.name
  arn  = aws_lambda_function.remediate.arn
}
resource "aws_cloudwatch_event_target" "guardduty" {
  rule = aws_cloudwatch_event_rule.guardduty.name
  arn  = aws_lambda_function.remediate.arn
}
resource "aws_lambda_permission" "sh" {
  statement_id  = "sh"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.securityhub.arn
}
resource "aws_lambda_permission" "gd" {
  statement_id  = "gd"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty.arn
}
output "lambda_name" { value = aws_lambda_function.remediate.function_name }
