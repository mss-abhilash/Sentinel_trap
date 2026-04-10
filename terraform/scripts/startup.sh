#!/bin/bash
# ============================================================================
# Sentinel-Trap — VM Startup Script (GCP)
# This runs automatically when the GCP instance boots.
# It installs Docker, moves SSHD to port 22222, and launches Cowrie.
# ============================================================================
set -euo pipefail

LOG_FILE="/var/log/sentinel-trap-startup.log"
exec > >(tee -a "$LOG_FILE") 2>&1

echo "=========================================="
echo "Sentinel-Trap Startup — $(date -u)"
echo "=========================================="

# ---------------------------------------------------------------------------
# Step 1: Move real SSHD to port 22222 (so Cowrie can use port 22)
# ---------------------------------------------------------------------------
if grep -q "^Port 22$" /etc/ssh/sshd_config || grep -q "^#Port 22$" /etc/ssh/sshd_config; then
    echo "[*] Moving SSHD from port 22 to port 22222..."
    sed -i 's/^#\?Port 22$/Port 22222/' /etc/ssh/sshd_config
    systemctl restart ssh
    echo "[✓] SSHD now listening on port 22222"
else
    echo "[✓] SSHD already configured on non-standard port"
fi

# ---------------------------------------------------------------------------
# Step 2: Install Docker (if not already installed)
# ---------------------------------------------------------------------------
if ! command -v docker &> /dev/null; then
    echo "[*] Installing Docker..."
    apt-get update -y
    apt-get install -y ca-certificates curl gnupg

    # Add Docker's official GPG key
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg

    # Add Docker repo
    echo \
      "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian \
      $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
      tee /etc/apt/sources.list.d/docker.list > /dev/null

    apt-get update -y
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

    systemctl enable docker
    systemctl start docker
    echo "[✓] Docker installed successfully"
else
    echo "[✓] Docker already installed"
fi

# ---------------------------------------------------------------------------
# Step 3: Create Cowrie deployment directory
# ---------------------------------------------------------------------------
COWRIE_DIR="/opt/sentinel-trap"
mkdir -p "$COWRIE_DIR"

echo "[*] Creating Docker Compose configuration..."

cat > "$COWRIE_DIR/docker-compose.yml" << 'COMPOSE_EOF'
services:
  cowrie:
    image: cowrie/cowrie:latest
    container_name: cowrie
    restart: always
    ports:
      - "22:2222"
      - "23:2223"
    volumes:
      - cowrie-logs:/cowrie/cowrie-git/var
    environment:
      - COWRIE_HOSTNAME=prod-web-server-01
    deploy:
      resources:
        limits:
          memory: 256M
          cpus: "0.50"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

volumes:
  cowrie-logs:
    name: cowrie-logs
COMPOSE_EOF

echo "[✓] Docker Compose config created"

# ---------------------------------------------------------------------------
# Step 4: Launch Cowrie
# ---------------------------------------------------------------------------
echo "[*] Pulling and starting Cowrie honeypot..."
cd "$COWRIE_DIR"
docker compose pull
docker compose up -d

echo ""
echo "=========================================="
echo "  🍯 Sentinel-Trap is LIVE!"
echo "  Honeypot listening on port 22"
echo "  Admin SSH on port 22222"
echo "=========================================="
echo "Startup completed at $(date -u)"
