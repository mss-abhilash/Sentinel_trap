# ============================================================================
# Sentinel-Trap — Firewall Rules (GCP)
# ============================================================================
# Security Architecture:
#   - Port 22    : OPEN to the world (honeypot trap)
#   - Port 22222 : Admin SSH (restricted to your IP)
#   - Outbound   : Blocked except DNS + apt updates (anti-DDoS)
# ============================================================================

# ---------------------------------------------------------------------------
# INBOUND: Allow SSH to Honeypot (Port 22) — The Trap
# ---------------------------------------------------------------------------
resource "google_compute_firewall" "allow_honeypot_ssh" {
  name    = "sentinel-trap-allow-honeypot"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"] # Open to the entire internet — intentional!
  target_tags   = ["sentinel-trap"]

  description = "Allow inbound SSH from anywhere to the Cowrie honeypot"
  priority    = 1000
}

# ---------------------------------------------------------------------------
# INBOUND: Allow Admin SSH (Port 22222) — Your Real Access
# ---------------------------------------------------------------------------
resource "google_compute_firewall" "allow_admin_ssh" {
  name    = "sentinel-trap-allow-admin"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22222"]
  }

  source_ranges = [var.admin_ip]
  target_tags   = ["sentinel-trap"]

  description = "Allow admin SSH access on non-standard port"
  priority    = 900
}

# ---------------------------------------------------------------------------
# OUTBOUND: Deny all outbound except DNS and apt — Anti-DDoS Protection
# ---------------------------------------------------------------------------
resource "google_compute_firewall" "deny_outbound" {
  name      = "sentinel-trap-deny-outbound"
  network   = "default"
  direction = "EGRESS"

  deny {
    protocol = "all"
  }

  target_tags        = ["sentinel-trap"]
  destination_ranges = ["0.0.0.0/0"]

  description = "Block all outbound traffic — prevents honeypot DDoS abuse"
  priority    = 1100
}

resource "google_compute_firewall" "allow_outbound_dns" {
  name      = "sentinel-trap-allow-dns"
  network   = "default"
  direction = "EGRESS"

  allow {
    protocol = "tcp"
    ports    = ["53"]
  }

  allow {
    protocol = "udp"
    ports    = ["53"]
  }

  target_tags        = ["sentinel-trap"]
  destination_ranges = ["0.0.0.0/0"]

  description = "Allow outbound DNS resolution"
  priority    = 1000
}

resource "google_compute_firewall" "allow_outbound_updates" {
  name      = "sentinel-trap-allow-updates"
  network   = "default"
  direction = "EGRESS"

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }

  target_tags        = ["sentinel-trap"]
  destination_ranges = ["0.0.0.0/0"]

  description = "Allow outbound HTTP/HTTPS for OS updates and Docker pulls"
  priority    = 1000
}
