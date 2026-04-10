# ============================================================================
# Sentinel-Trap — Main Terraform Configuration (GCP)
# Deploys an e2-micro GCP instance with Docker pre-installed for Cowrie
# ============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

# ---------------------------------------------------------------------------
# Provider
# ---------------------------------------------------------------------------
provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}

# ---------------------------------------------------------------------------
# Compute Instance — Sentinel-Trap Honeypot VM
# ---------------------------------------------------------------------------
resource "google_compute_instance" "sentinel_trap" {
  name         = var.instance_name
  machine_type = "e2-micro"
  zone         = var.zone

  tags = ["sentinel-trap", "honeypot"]

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
      size  = 10 # GB — minimum for free tier
      type  = "pd-standard"
    }
  }

  network_interface {
    network = "default"

    # Ephemeral public IP — required for attackers to find us
    access_config {}
  }

  # Startup script installs Docker, moves SSHD, and launches Cowrie
  metadata = {
    startup-script = file("${path.module}/scripts/startup.sh")
  }

  # Allow the instance to be stopped for cost savings
  scheduling {
    preemptible       = false
    automatic_restart = true
  }

  # Service account with minimal permissions
  service_account {
    scopes = ["logging-write", "monitoring-write"]
  }

  labels = {
    project     = "sentinel-trap"
    environment = "honeypot"
    managed_by  = "terraform"
  }
}
