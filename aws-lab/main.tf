terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# ============ VULNERABLE LAMBDA 1: Over-permissioned Lambda ============
# This Lambda has iam:PassRole which is the entry point

resource "aws_iam_role" "vulnerable_lambda_role" {
  name = "${var.project_name}-vulnerable-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "lambda.amazonaws.com"
      }
    }]
  })

  tags = {
    Name        = "Vulnerable Lambda Role"
    Environment = "lab"
    Purpose     = "cloud-misconfig-lab"
  }
}

# Overly permissive policy: allows iam:PassRole for ANY role
resource "aws_iam_role_policy" "vulnerable_lambda_policy" {
  name = "${var.project_name}-vulnerable-lambda-policy"
  role = aws_iam_role.vulnerable_lambda_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "LambdaBasicExecution"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Sid    = "OverlyPermissivePassRole"
        Effect = "Allow"
        Action = "iam:PassRole"
        Resource = "*"
        # VULNERABILITY: No condition on iam:PassedToService
        # This allows passing ANY role to ANY service
      },
      {
        Sid    = "EnumerateIAM"
        Effect = "Allow"
        Action = [
          "iam:ListRoles",
          "iam:GetRole",
          "iam:ListRolePolicies",
          "iam:GetRolePolicy",
          "iam:ListAttachedRolePolicies",
          "iam:ListInstanceProfiles"
        ]
        Resource = "*"
      },
      {
        Sid    = "LambdaManagement"
        Effect = "Allow"
        Action = [
          "lambda:CreateFunction",
          "lambda:InvokeFunction",
          "lambda:UpdateFunctionConfiguration",
          "lambda:GetFunction",
          "lambda:ListFunctions",
          "lambda:AddPermission",
          "lambda:DeleteFunction"
        ]
        Resource = "*"
      },
      {
        Sid    = "CreateAdminBackdoor"
        Effect = "Allow"
        Action = [
          "iam:CreateRole",
          "iam:AttachRolePolicy",
          "iam:PutRolePolicy",
          "iam:CreateAccessKey",
          "iam:CreateUser",
          "iam:AttachUserPolicy",
          "iam:PutUserPolicy",
          "iam:CreatePolicy",
          "iam:CreatePolicyVersion",
          "iam:SetDefaultPolicyVersion"
        ]
        Resource = "*"
      }
    ]
  })
}

# Attach basic Lambda execution policy
resource "aws_iam_role_policy_attachment" "lambda_basic" {
  role       = aws_iam_role.vulnerable_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# The vulnerable Lambda function
resource "aws_lambda_function" "vulnerable_app" {
  filename         = data.archive_file.lambda_zip.output_path
  function_name    = "${var.project_name}-vulnerable-app"
  role             = aws_iam_role.vulnerable_lambda_role.arn
  handler          = "index.handler"
  runtime          = "python3.11"
  timeout          = 30
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256

  environment {
    variables = {
      STAGE = "production"
      # Intentionally exposed for demo
      INTERNAL_API_KEY = "sk-lab-demo-key-12345"
    }
  }

  tags = {
    Name        = "Vulnerable Application Lambda"
    Environment = "lab"
  }
}

# Lambda function URL (no auth required - another vulnerability)
resource "aws_lambda_function_url" "vulnerable_app_url" {
  function_name      = aws_lambda_function.vulnerable_app.function_name
  authorization_type = "NONE"

  cors {
    allow_origins = ["*"]
    allow_methods = ["*"]
    allow_headers = ["*"]
  }
}

# ============ ADMIN ROLE (Target for Privilege Escalation) ============
resource "aws_iam_role" "admin_role" {
  name = "${var.project_name}-admin-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      },
      {
        # VULNERABILITY: Allows any AWS account to assume this role
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          AWS = "*"
        }
        # No ExternalId, no condition on source account
      }
    ]
  })

  tags = {
    Name        = "Admin Role"
    Environment = "lab"
  }
}

resource "aws_iam_role_policy_attachment" "admin_admin" {
  role       = aws_iam_role.admin_role.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# ============ S3 BUCKET (Data Exfiltration Target) ============
resource "aws_s3_bucket" "sensitive_data" {
  bucket = "${var.project_name}-sensitive-data-${random_string.bucket_suffix.result}"

  tags = {
    Name        = "Sensitive Data Bucket"
    Environment = "lab"
  }
}

resource "random_string" "bucket_suffix" {
  length  = 8
  special = false
  upper   = false
}

# Public access block - INTENTIONALLY DISABLED for lab
resource "aws_s3_bucket_public_access_block" "sensitive_data" {
  bucket = aws_s3_bucket.sensitive_data.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Public bucket policy
resource "aws_s3_bucket_policy" "sensitive_data" {
  bucket = aws_s3_bucket.sensitive_data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.sensitive_data.arn}/*"
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.sensitive_data]
}

# Sample sensitive data
resource "aws_s3_object" "secrets" {
  bucket  = aws_s3_bucket.sensitive_data.id
  key     = "secrets/credentials.json"
  content = jsonencode({
    database = {
      host     = "prod-db.internal"
      username = "admin"
      password = "SuperSecretPassword123!"
    }
    api_keys = {
      stripe     = "sk_live_1234567890abcdef"
      sendgrid   = "SG.1234567890abcdef"
    }
  })
  content_type = "application/json"
}

# ============ VPC & SECURITY GROUPS (Network Misconfig) ============
resource "aws_vpc" "lab_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "${var.project_name}-vpc"
  }
}

resource "aws_internet_gateway" "lab_igw" {
  vpc_id = aws_vpc.lab_vpc.id

  tags = {
    Name = "${var.project_name}-igw"
  }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab_vpc.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = {
    Name = "${var.project_name}-public-subnet"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab_igw.id
  }

  tags = {
    Name = "${var.project_name}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Overly permissive security group
resource "aws_security_group" "wide_open" {
  name        = "${var.project_name}-wide-open-sg"
  description = "Intentionally permissive security group for lab"
  vpc_id      = aws_vpc.lab_vpc.id

  # Allow ALL inbound traffic from anywhere
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = -1
    to_port     = -1
    protocol    = "icmp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "Wide Open Security Group"
  }
}

# ============ EC2 INSTANCE (Optional pivot target) ============
data "aws_ami" "amazon_linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }
}

resource "aws_instance" "pivot_target" {
  ami                    = data.aws_ami.amazon_linux.id
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.wide_open.id]
  iam_instance_profile   = aws_iam_instance_profile.ec2_profile.name

  user_data = <<-EOF
              #!/bin/bash
              yum update -y
              yum install -y httpd
              systemctl start httpd
              systemctl enable httpd
              echo "<h1>Cloud Misconfig Lab - Pivot Target</h1>" > /var/www/html/index.html
              EOF

  tags = {
    Name = "${var.project_name}-pivot-target"
  }
}

resource "aws_iam_role" "ec2_role" {
  name = "${var.project_name}-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "ec2.amazonaws.com"
      }
    }]
  })
}

resource "aws_iam_role_policy" "ec2_policy" {
  name = "${var.project_name}-ec2-policy"
  role = aws_iam_role.ec2_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.sensitive_data.arn,
          "${aws_s3_bucket.sensitive_data.arn}/*"
        ]
      }
    ]
  })
}

resource "aws_iam_instance_profile" "ec2_profile" {
  name = "${var.project_name}-ec2-profile"
  role = aws_iam_role.ec2_role.name
}

# ============ DATA SOURCES ============
data "aws_availability_zones" "available" {
  state = "available"
}

data "archive_file" "lambda_zip" {
  type        = "zip"
  output_path = "${path.module}/lambda_function.zip"

  source {
    filename = "index.py"
    content  = <<-EOF
import json
import boto3
import os

def handler(event, context):
    '''
    Vulnerable Lambda - intentionally contains misconfigurations
    '''
    # Log everything (information disclosure)
    print(f"Event: {json.dumps(event)}")
    print(f"Environment: {json.dumps(dict(os.environ))}")

    action = event.get('pathParameters', {}).get('action', 'status')

    if action == 'status':
        return {
            'statusCode': 200,
            'body': json.dumps({
                'status': 'running',
                'version': '1.0.0',
                'environment': os.environ.get('STAGE', 'unknown'),
                # Information disclosure
                'internal_api_key': os.environ.get('INTERNAL_API_KEY', 'not set')[:10] + '...'
            })
        }

    elif action == 'list-roles':
        # Demonstrates iam:ListRoles capability
        iam = boto3.client('iam')
        try:
            roles = iam.list_roles()['Roles']
            return {
                'statusCode': 200,
                'body': json.dumps([r['RoleName'] for r in roles])
            }
        except Exception as e:
            return {'statusCode': 500, 'body': str(e)}

    elif action == 'exec':
        # Dangerous - executes arbitrary commands via Lambda
        # This is a honeypot action to demonstrate the risk
        command = event.get('queryStringParameters', {}).get('cmd', 'whoami')
        return {
            'statusCode': 200,
            'body': json.dumps({
                'executed': command,
                'warning': 'This endpoint is intentionally dangerous for lab purposes'
            })
        }

    return {'statusCode': 404, 'body': 'Not found'}
    EOF
  }
}

# ============ OUTPUTS ============
output "vulnerable_lambda_url" {
  description = "URL of the vulnerable Lambda function"
  value       = aws_lambda_function_url.vulnerable_app_url.function_url
}

output "vulnerable_lambda_role_arn" {
  description = "ARN of the vulnerable Lambda role (entry point)"
  value       = aws_iam_role.vulnerable_lambda_role.arn
}

output "admin_role_arn" {
  description = "ARN of the admin role (escalation target)"
  value       = aws_iam_role.admin_role.arn
}

output "s3_bucket_name" {
  description = "Name of the vulnerable S3 bucket"
  value       = aws_s3_bucket.sensitive_data.id
}

output "ec2_public_ip" {
  description = "Public IP of the EC2 pivot target"
  value       = aws_instance.pivot_target.public_ip
}

output "security_group_id" {
  description = "ID of the overly permissive security group"
  value       = aws_security_group.wide_open.id
}
