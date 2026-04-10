# Sentinel-Trap

SSH Honeypot with real-time analytics dashboard. Deploys a fake SSH server on GCP, captures attacker activity, and visualizes it.

---

## Architecture

```
Attacker (port 22) ──▶ GCP Firewall ──▶ e2-micro VM ──▶ Docker / Cowrie Honeypot
                                                              │
                                                         cowrie.json
                                                              │
Your Machine ◀── SSH log sync ◀── port 22222 ──────────────────┘
     │
Dashboard (localhost:8080)
```

---

## Project Structure

```
CLOUDSecAAT/
├── terraform/
│   ├── main.tf              # GCP instance
│   ├── variables.tf          # Config variables
│   ├── outputs.tf            # IP and SSH commands
│   ├── firewall.tf           # Network rules
│   └── scripts/startup.sh    # Docker + Cowrie install
├── docker/
│   ├── docker-compose.yml    # Cowrie container
│   └── cowrie.cfg            # Honeypot config
├── dashboard/
│   ├── dashboard_server.py   # Analytics backend
│   ├── index.html            # Dashboard frontend
│   └── cache.json            # Persisted GeoIP data
├── scripts/
│   ├── sentinel_watcher.py   # Terminal monitor
│   ├── sync_logs.sh          # VM log sync
│   └── requirements.txt
└── README.md
```

---

## Quick Resume (How to Start Again)

If you have previously shut down the project with `terraform destroy`, follow these steps to bring it back online:

**1. Redeploy the Cloud Infrastructure**
```bash
cd terraform
terraform apply -var="project_id=sentinel-trap-2026"
# Type 'yes' when prompted.
```

**2. Start Log Sync (Terminal 1)**
```bash
# In project root
bash scripts/sync_logs.sh
```

**3. Start Dashboard (Terminal 2)**
```bash
cd dashboard
python3 dashboard_server.py --log /tmp/cowrie_live.json
```

---

- [Terraform](https://developer.hashicorp.com/terraform/install)
- [gcloud CLI](https://cloud.google.com/sdk/docs/install) authenticated
- GCP project with billing enabled
- Python 3.10+

---

## Deploy

```bash
# Authenticate
gcloud auth login
gcloud auth application-default login
gcloud config set project YOUR_PROJECT_ID
gcloud services enable compute.googleapis.com

# Provision infrastructure
cd terraform/
terraform init
terraform apply -var="project_id=YOUR_PROJECT_ID"
```

Terraform outputs the VM IP, admin SSH command, and self-test command.

---

## Run the Dashboard

**Terminal 1 — Start log sync:**
```bash
bash scripts/sync_logs.sh
```

**Terminal 2 — Start dashboard:**
```bash
cd dashboard/
python3 dashboard_server.py --port 8080 --log /tmp/cowrie_live.json
```

Open `http://localhost:8080` in your browser.

---

## Stopping & Resuming

### 1. Pausing Monitoring (Keep Honeypot Live)
If you want the honeypot to continue catching attacks on GCP while you stop the local dashboard:
- In the **Dashboard** terminal: Press `Ctrl+C`.
- In the **Log Sync** terminal: Press `Ctrl+C`.
- To resume, simply run the start commands again.

### 2. Stopping Everything (Full Shutdown)
To stop the honeypot entirely and **stop GCP billing**, you must destroy the infrastructure:
```bash
cd terraform/
terraform destroy -var="project_id=YOUR_PROJECT_ID"
```

### 3. Resuming from Shutdown
If you previously ran `terraform destroy`, you can bring everything back online with:
```bash
cd terraform/
terraform apply -var="project_id=YOUR_PROJECT_ID"
# After deployment, restart 'sync_logs.sh' and 'dashboard_server.py'
```

---

## Reset and Cleanup

### Clear dashboard cache (GeoIP data)
```bash
cd dashboard/
python3 dashboard_server.py --clear
```

### Reset honeypot (wipe attacker data on VM)
```bash
gcloud compute ssh sentinel-trap \
  --zone=us-central1-b \
  --project=YOUR_PROJECT_ID \
  -- -p 22222 "sudo docker restart cowrie"
```

### Clear local synced logs
```bash
rm /tmp/cowrie_live.json
```

### Delete VM and all cloud resources
```bash
cd terraform/
terraform destroy -var="project_id=YOUR_PROJECT_ID"
```

> Always run `terraform destroy` when done to stop billing.

---

## Simulation & Security

### How to Simulate Attacks
You can test the honeypot by performing your own "attacks." Cowrie is configured to accept common passwords and provide a fake shell environment.

**1. Manual Simulation**
Try connecting via SSH using common credentials:
```bash
ssh root@<HONEYPOT_IP>
ssh root@104.198.143.4    # Try password: admin
ssh admin@<HONEYPOT_IP>   # Try password: password
# Once inside, run: whoami, ls -la, cat /etc/passwd
# Type 'exit' to log out.
```

**2. Batch Simulation (Brute-force)**
If you have `sshpass` installed (`brew install hudochenkov/sshpass/sshpass`), you can simulate a brute-force attack:
```bash
for pw in 123456 password admin root qwerty; do
  sshpass -p "$pw" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 root@<HONEYPOT_IP> "whoami" 2>/dev/null
  echo "Tried: $pw"
done
```

### Why is it safe?
Simulating attacks against Sentinel-Trap is safe due to several layers of protection:
- **Emulated Shell**: Attackers (and you) are trapped in a fake shell. No commands actually touch the host operating system.
- **Network Egress Filtering**: Strict GCP firewall rules block the honeypot from making outbound connections, ensuring it cannot be used as a pivot point for further attacks.
- **Containerization**: Everything runs inside a Docker container, providing an additional layer of isolation from the VM.
- **Stateless Reset**: A simple `docker restart cowrie` wipes all session data and traces in the emulated environment.

---

## Useful Commands

```bash
# SSH into VM for admin
gcloud compute ssh sentinel-trap --zone=us-central1-b --project=YOUR_PROJECT_ID -- -p 22222

# Check Cowrie is running
sudo docker ps

# View raw logs on VM
sudo tail -f /var/lib/docker/volumes/cowrie-logs/_data/log/cowrie/cowrie.json

# Restart Cowrie (keeps VM, wipes attacker traces)
sudo docker restart cowrie

# Delete Cowrie log volume entirely
sudo docker volume rm cowrie-logs
```

---

## Security

| Control | Detail |
|---|---|
| VM isolation | Dedicated instance, no shared keys |
| Container isolation | Attacker trapped in Docker |
| Outbound blocking | Firewall blocks egress except DNS |
| Stateless reset | `docker restart cowrie` wipes state |

---

## GCP Free Tier

| Resource | Free Allowance |
|---|---|
| e2-micro VM | 1/month (us-central1) |
| Standard HDD | 30 GB/month |
| Egress | 1 GB/month |

New accounts get $300 in credits for 90 days.

---

## References

- [Cowrie SSH Honeypot](https://github.com/cowrie/cowrie)
- [Terraform GCP Provider](https://registry.terraform.io/providers/hashicorp/google/latest)
- [GCP Free Tier](https://cloud.google.com/free)
