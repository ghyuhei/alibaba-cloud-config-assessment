# Read-only cross-account assessment role for alibaba-cloud-config-assessment.
#
# Deploy this IN EACH MEMBER ACCOUNT you want to assess. It creates a RAM role
# that ONLY the assessment principal (in your management/security account) may
# assume, and attaches the system ReadOnlyAccess policy (no write/delete).
#
# The collector then assumes it:
#   collect_evidence.py --rd-assess-members --assume-role-name <role_name> ...
#
# NOTES
# - Verify the alicloud provider version and the exact system policy name in YOUR
#   partition (China vs International) before apply. ReadOnlyAccess is the broad
#   read-all system policy; swap in narrower Aliyun*ReadOnlyAccess policies if you
#   prefer to scope further.
# - For Resource-Directory-wide rollout, apply this per member account (provider
#   aliases, a CI matrix, or Terraform workspaces). See deploy/README.md.

terraform {
  required_version = ">= 1.3.0"

  required_providers {
    alicloud = {
      source  = "aliyun/alicloud"
      version = ">= 1.252.0, < 2.0.0"
    }
  }
}

variable "assessment_account_uid" {
  type        = string
  description = "UID of the account that runs the assessment (management/security). It will be allowed to AssumeRole."

  validation {
    condition     = can(regex("^[0-9]{16,20}$", var.assessment_account_uid))
    error_message = "assessment_account_uid must be a 16-20 digit Alibaba Cloud account UID."
  }
}

variable "assessment_principal" {
  type        = string
  default     = "role/AssessmentRunner"
  description = "Specific principal in the assessment account allowed to assume, e.g. 'role/AssessmentRunner' or 'user/<name>'. Avoid whole-account trust."

  validation {
    condition     = can(regex("^(role/[A-Za-z0-9][A-Za-z0-9.-]{0,63}|user/[A-Za-z0-9][A-Za-z0-9.@_-]{0,63})$", var.assessment_principal))
    error_message = "assessment_principal must be role/<RAM-role-name> or user/<RAM-user-name>."
  }
}

variable "role_name" {
  type        = string
  default     = "ReadOnlyAuditRole"
  description = "Must match --assume-role-name passed to collect_evidence.py."

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$", var.role_name))
    error_message = "role_name must be 1-64 characters using letters, digits, periods, or hyphens."
  }
}

# Trust policy: ONLY the assessment principal may assume this role.
locals {
  assume_role_policy = jsonencode({
    Version = "1"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRole"
      Principal = {
        RAM = ["acs:ram::${var.assessment_account_uid}:${var.assessment_principal}"]
      }
    }]
  })
}

resource "alicloud_ram_role" "assessment" {
  role_name                   = var.role_name
  assume_role_policy_document = local.assume_role_policy
  description                 = "Read-only role for alibaba-cloud-config-assessment (managed by Terraform)."
  max_session_duration        = 3600
}

# Read-only across services. No write/delete permissions are granted.
resource "alicloud_ram_role_policy_attachment" "readonly" {
  role_name   = alicloud_ram_role.assessment.role_name
  policy_name = "ReadOnlyAccess"
  policy_type = "System"
}

data "alicloud_caller_identity" "current" {}

output "assessment_role_arn" {
  value       = "acs:ram::${data.alicloud_caller_identity.current.account_id}:role/${alicloud_ram_role.assessment.role_name}"
  description = "Role ARN in this member account. Pass the role NAME to collect_evidence.py --assume-role-name."
}
