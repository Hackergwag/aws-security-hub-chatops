data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

data "aws_security_group" "default" {
  name   = "default"
  vpc_id = data.aws_vpc.default.id
}
resource "aws_s3_bucket" "security_logs" {
  bucket = "bobby-security-logs-demo-2026"
}

resource "aws_s3_bucket_public_access_block" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_kms_key" "security_logs" {
  description             = "KMS key for security log encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableIAMUserPermissions"
        Effect = "Allow"

        Principal = {
          AWS = "arn:aws:iam::000000000000:root"
        }

        Action   = "kms:*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_s3_bucket_server_side_encryption_configuration" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.security_logs.arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  rule {
    id     = "expire-old-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# Dedicated destination bucket for S3 access logs
resource "aws_s3_bucket" "access_logs" {
  #checkov:skip=CKV_AWS_144:Secondary access-log destination; primary security evidence bucket has cross-region replication
  #checkov:skip=CKV_AWS_145:SSE-S3 retained for S3 server access log delivery compatibility
  bucket = "bobby-security-access-logs-2026"
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

#checkov:skip=CKV_AWS_145:SSE-S3 is retained for S3 server access log delivery compatibility
resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_logging" "security_logs" {
  bucket        = aws_s3_bucket.security_logs.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "s3-access-logs/"
}

# Enable S3 event notifications through EventBridge
#checkov:skip=CKV2_AWS_62:EventBridge notifications are enabled on the primary security logs bucket
resource "aws_s3_bucket_notification" "security_logs" {
  bucket      = aws_s3_bucket.security_logs.id
  eventbridge = true
}

resource "aws_s3_bucket_notification" "access_logs" {
  bucket      = aws_s3_bucket.access_logs.id
  eventbridge = true
}

# Cross-region replication destination bucket
#checkov:skip=CKV_AWS_18:Destination bucket is not configured to log to itself
#checkov:skip=CKV_AWS_144:Destination bucket is not recursively replicated
#checkov:skip=CKV2_AWS_62:Destination bucket does not require event notifications
resource "aws_s3_bucket" "replica_logs" {
  #checkov:skip=CKV_AWS_18:Dedicated replication destination; recursive access logging is not configured
  #checkov:skip=CKV2_AWS_62:Dedicated replication destination does not require EventBridge notifications
  provider = aws.replica
  bucket   = "bobby-security-replica-logs-2026"
}

resource "aws_s3_bucket_public_access_block" "replica_logs" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "replica_logs" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "replica_logs" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica_logs.id

  rule {
    id     = "expire-replicated-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_kms_key" "replica_logs" {
  provider                = aws.replica
  description             = "KMS key for replicated security logs"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        AWS = "arn:aws:iam::000000000000:root"
      }
      Action   = "kms:*"
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket_server_side_encryption_configuration" "replica_logs" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.replica_logs.arn
    }
  }
}

# IAM role assumed by S3 for cross-region replication
data "aws_iam_policy_document" "replication_assume_role" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["s3.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "s3_replication" {
  name               = "security-logs-replication-role"
  assume_role_policy = data.aws_iam_policy_document.replication_assume_role.json
}

data "aws_iam_policy_document" "replication_permissions" {
  statement {
    effect = "Allow"

    actions = [
      "s3:GetReplicationConfiguration",
      "s3:ListBucket"
    ]

    resources = [aws_s3_bucket.security_logs.arn]
  }

  statement {
    effect = "Allow"

    actions = [
      "s3:GetObjectVersionForReplication",
      "s3:GetObjectVersionAcl",
      "s3:GetObjectVersionTagging",
      "s3:ReplicateObject",
      "s3:ReplicateDelete",
      "s3:ReplicateTags"
    ]

    resources = ["${aws_s3_bucket.security_logs.arn}/*"]
  }

  statement {
    effect = "Allow"

    actions = [
      "s3:ReplicateObject",
      "s3:ReplicateDelete",
      "s3:ReplicateTags"
    ]

    resources = ["${aws_s3_bucket.replica_logs.arn}/*"]
  }

  statement {
    effect = "Allow"

    actions = ["kms:Decrypt"]

    resources = [aws_kms_key.security_logs.arn]
  }

  statement {
    effect = "Allow"

    actions = ["kms:Encrypt"]

    resources = [aws_kms_key.replica_logs.arn]
  }
}

resource "aws_iam_policy" "s3_replication" {
  name   = "security-logs-replication-policy"
  policy = data.aws_iam_policy_document.replication_permissions.json
}

resource "aws_iam_role_policy_attachment" "s3_replication" {
  role       = aws_iam_role.s3_replication.name
  policy_arn = aws_iam_policy.s3_replication.arn
}

# Cross-region replication configuration
resource "aws_s3_bucket_replication_configuration" "security_logs" {
  depends_on = [
    aws_s3_bucket_versioning.security_logs,
    aws_s3_bucket_versioning.replica_logs,
    aws_iam_role_policy_attachment.s3_replication
  ]

  bucket = aws_s3_bucket.security_logs.id
  role   = aws_iam_role.s3_replication.arn

  rule {
    id       = "security-logs-cross-region-replication"
    priority = 1
    status   = "Enabled"

    filter {}

    source_selection_criteria {
      sse_kms_encrypted_objects {
        status = "Enabled"
      }
    }

    destination {
      bucket = aws_s3_bucket.replica_logs.arn

      encryption_configuration {
        replica_kms_key_id = aws_kms_key.replica_logs.arn
      }
    }
  }
}

# ============================================================
# PHASE 3: SOAR LAMBDA AND EVENTBRIDGE INFRASTRUCTURE
# ============================================================

resource "aws_iam_role" "soar_lambda" {
  name = "security-hub-soar-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Service = "lambda.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "soar_lambda" {
  name = "security-hub-soar-execution-policy"
  role = aws_iam_role.soar_lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Effect = "Allow"
        Action = [
          "s3:PutObject"
        ]
        Resource = "${aws_s3_bucket.security_logs.arn}/*"
      },
      {
        Effect = "Allow"
        Action = [
          "iam:PutUserPolicy",
          "iam:ListAccessKeys",
          "iam:UpdateAccessKey"
        ]
        Resource = "arn:aws:iam::000000000000:user/*"
      },
      {
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "ec2:RevokeSecurityGroupIngress"
        ]
        Resource = "arn:aws:ec2:*:000000000000:security-group/*"
      },      {
        Effect = "Allow"
        Action = [
          "ec2:CreateNetworkInterface",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DeleteNetworkInterface",
          "ec2:AssignPrivateIpAddresses",
          "ec2:UnassignPrivateIpAddresses"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "kms:Encrypt",
          "kms:GenerateDataKey"
        ]
        Resource = aws_kms_key.security_logs.arn
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "soar_lambda" {
  name              = "/aws/lambda/security-hub-soar-remediator"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.security_logs.arn
}
#checkov:skip=CKV_AWS_117:VPC deployment requires additional networking and outbound connectivity configuration.
#checkov:skip=CKV_AWS_272:Code signing requires an AWS Signer profile and deployment signing workflow.
#checkov:skip=CKV_AWS_116:DLQ requires additional SQS infrastructure; deferred to production hardening.
resource "aws_lambda_function" "soar_remediator" {
  function_name    = "security-hub-soar-remediator"
  role             = aws_iam_role.soar_lambda.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = "${path.module}/../build/soar-handler.zip"
  source_code_hash = filebase64sha256("${path.module}/../build/soar-handler.zip")
  timeout                        = 30
  reserved_concurrent_executions = 5
  kms_key_arn                    = aws_kms_key.security_logs.arn
  vpc_config {
    subnet_ids         = data.aws_subnets.default.ids
    security_group_ids = [data.aws_security_group.default.id]
  }
  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      AUDIT_BUCKET = aws_s3_bucket.security_logs.bucket
      LOCALSTACK_ENDPOINT = "http://localhost.localstack.cloud:4566"
    }
  }

  depends_on = [
    aws_iam_role_policy.soar_lambda,
    aws_cloudwatch_log_group.soar_lambda
  ]
}

resource "aws_cloudwatch_event_bus" "security_findings" {
  name = "security-hub-soar-event-bus"
}

resource "aws_cloudwatch_event_rule" "security_findings" {
  name           = "security-hub-soar-findings-rule"
  description    = "Routes GuardDuty and Security Hub findings to the SOAR Lambda"
  event_bus_name = aws_cloudwatch_event_bus.security_findings.name

  event_pattern = jsonencode({
    source = [
      "aws.guardduty",
      "aws.securityhub"
    ]
  })
}

resource "aws_cloudwatch_event_target" "soar_lambda" {
  rule           = aws_cloudwatch_event_rule.security_findings.name
  event_bus_name = aws_cloudwatch_event_bus.security_findings.name
  target_id      = "soar-remediator-lambda"
  arn            = aws_lambda_function.soar_remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.soar_remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.security_findings.arn
}
