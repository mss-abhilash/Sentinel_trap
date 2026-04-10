# ============================================================================
# Sentinel-Trap — Outputs (GCP)
# ============================================================================

output "honeypot_external_ip" {
  description = "Public IP of the honeypot VM — attackers will connect to this"
  value       = google_compute_instance.sentinel_trap.network_interface[0].access_config[0].nat_ip
}

output "admin_ssh_command" {
  description = "Command to SSH into the VM for admin access (port 22222)"
  value       = "ssh -p 22222 $(whoami)@${google_compute_instance.sentinel_trap.network_interface[0].access_config[0].nat_ip}"
}

output "self_hack_command" {
  description = "Command to test the honeypot by SSHing to it as an attacker (port 22)"
  value       = "ssh root@${google_compute_instance.sentinel_trap.network_interface[0].access_config[0].nat_ip}"
}

output "instance_name" {
  description = "Name of the deployed VM instance"
  value       = google_compute_instance.sentinel_trap.name
}

output "instance_zone" {
  description = "Zone where the VM is deployed"
  value       = google_compute_instance.sentinel_trap.zone
}
