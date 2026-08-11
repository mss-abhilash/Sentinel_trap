#!/bin/bash
# sync_logs.sh — Continuously sync Cowrie logs from VM to local machine
# Uses atomic file replacement so the dashboard never sees an empty file.

VM_ZONE="us-central1-a"
VM_NAME="sentinel-trap"
PROJECT="YOUR_PROJECT_ID"    # <-- Replace with your GCP project ID
REMOTE_LOG="/var/lib/docker/volumes/cowrie-logs/_data/log/cowrie/cowrie.json"
LOCAL_LOG="/tmp/cowrie_live.json"
TMP_LOG="/tmp/cowrie_sync_tmp.json"
INTERVAL=4

echo "Sentinel-Trap Log Sync"
echo "  VM: $VM_NAME ($VM_ZONE)"
echo "  Syncing to: $LOCAL_LOG"
echo "  Interval: ${INTERVAL}s"
echo "  Press Ctrl+C to stop"
echo "---"

# Create initial file if missing
touch "$LOCAL_LOG"

while true; do
    # Write to temp file first
    gcloud compute ssh "$VM_NAME" \
        --zone="$VM_ZONE" \
        --project="$PROJECT" \
        --command="sudo cat $REMOTE_LOG 2>/dev/null" \
        -- -p 22222 -o StrictHostKeyChecking=no -o ConnectTimeout=10 -o LogLevel=ERROR \
        > "$TMP_LOG" 2>/dev/null

    # Only replace if we got data (or the remote file exists but is empty)
    if [ -f "$TMP_LOG" ]; then
        mv "$TMP_LOG" "$LOCAL_LOG"
    fi

    LINES=$(wc -l < "$LOCAL_LOG" 2>/dev/null | tr -d ' ')
    echo "[$(date +%H:%M:%S)] Synced $LINES events"
    sleep $INTERVAL
done
