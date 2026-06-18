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
  required_providers {
    alicloud = {
      source  = "aliyun/alicloud"
      version = ">= 1.200.0"
    }
  }
}

variable "assessment_account_uid" {
  type        = string
  description = "UID of the account that runs the assessment (management/security). It will be allowed to AssumeRole."
}

variable "assessment_principal" {
  type        = string
  default     = "root"
  description = "Principal in the assessment account allowed to assume: 'root' (whole account) or 'user/<name>' / 'role/<name>' for least privilege."
}

variable "role_name" {
  type        = string
  default     = "ReadOnlyAuditRole"
  description = "Must match --assume-role-name passed to collect_evidence.py."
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
  name                 = var.role_name
  document             = local.assume_role_policy
  description          = "Read-only role for alibaba-cloud-config-assessment (managed by Terraform)."
  max_session_duration = 3600
  force                = true
}

# Read-only across services. No write/delete permissions are granted.
resource "alicloud_ram_role_policy_attachment" "readonly" {
  role_name   = alicloud_ram_role.assessment.name
  policy_name = "ReadOnlyAccess"
  policy_type = "System"
}

data "alicloud_caller_identity" "current" {}

output "assessment_role_arn" {
  value       = "acs:ram::${data.alicloud_caller_identity.current.account_id}:role/${alicloud_ram_role.assessment.name}"
  description = "Role ARN in this member account. Pass the role NAME to collect_evidence.py --assume-role-name."
}
