# ============================================================================
# Sentinel-Trap — Input Variables (GCP)
# ============================================================================

variable "project_id" {
  description = "Your GCP project ID (required). Set via: terraform apply -var='project_id=my-project'"
  type        = string

  validation {
    condition     = length(var.project_id) > 0
    error_message = "project_id must not be empty. Provide your GCP project ID."
  }
}

variable "region" {
  description = "GCP region (us-central1 is Free Tier eligible)"
  type        = string
  default     = "us-central1"
}

variable "zone" {
  description = "GCP zone within the region"
  type        = string
  default     = "us-central1-a"
}

variable "instance_name" {
  description = "Name of the honeypot VM instance"
  type        = string
  default     = "sentinel-trap"
}

variable "admin_ip" {
  description = "Your IP address for admin SSH access (CIDR notation, e.g. 203.0.113.5/32). Leave as 0.0.0.0/0 to allow all."
  type        = string
  default     = "0.0.0.0/0"
}
