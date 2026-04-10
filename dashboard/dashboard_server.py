#!/usr/bin/env python3
"""
Sentinel-Trap Analytics Dashboard Server

Lightweight HTTP server that serves the dashboard and provides a REST API
for reading Cowrie honeypot JSON logs.

Usage:
    python3 dashboard_server.py --port 8080 --log /path/to/cowrie.json
    python3 dashboard_server.py --clear   # Reset all cached data
"""

import json
import os
import sys
import time
import threading
import argparse
from http.server import HTTPServer, SimpleHTTPRequestHandler
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from urllib.parse import urlparse

# GeoIP lookup using standard library only
import urllib.request
import urllib.error

DEFAULT_LOG_PATH = "/var/lib/docker/volumes/cowrie-logs/_data/log/cowrie/cowrie.json"
DEFAULT_PORT = 8080
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cache.json")

# GeoIP cache (persisted to disk)
geoip_cache = {}

def get_geoip(ip: str) -> dict:
    """Look up geographical location of an IP address using ip-api.com."""
    if ip in geoip_cache:
        return geoip_cache[ip]

    # Skip private/local IPs
    if ip.startswith(("127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3")):
        result = {"country": "Private", "city": "Internal", "lat": 0, "lon": 0}
        geoip_cache[ip] = result
        return result

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp"
        with urllib.request.urlopen(url, timeout=5) as response:
            data = json.loads(response.read().decode())
            if data.get("status") == "success":
                result = {
                    "country": data.get("country", "Unknown"),
                    "countryCode": data.get("countryCode", "??"),
                    "city": data.get("city", "Unknown"),
                    "lat": data.get("lat", 0),
                    "lon": data.get("lon", 0),
                    "isp": data.get("isp", "Unknown")
                }
                geoip_cache[ip] = result
                return result
    except Exception as e:
        print(f"  [GeoIP] Error for {ip}: {e}")

    # Fallback/Error
    result = {"country": "Unknown", "city": "Unknown", "lat": 0, "lon": 0}
    geoip_cache[ip] = result
    return result


class LogAnalyzer:
    def __init__(self, log_path: str, cache_path: str):
        self.log_path = log_path
        self.cache_path = cache_path
        self.events = []
        self.last_size = 0
        self.lock = threading.Lock()
        self._load_cache()

    def _load_cache(self):
        global geoip_cache
        if os.path.exists(self.cache_path):
            try:
                with open(self.cache_path, "r") as f:
                    data = json.load(f)
                geoip_cache = data.get("geoip_cache", {})
                print(f"  Loaded {len(geoip_cache)} cached GeoIP entries")
            except Exception:
                pass

    def _save_cache(self):
        try:
            with open(self.cache_path, "w") as f:
                json.dump({"geoip_cache": geoip_cache}, f)
        except Exception:
            pass

    def reload(self):
        try:
            if not os.path.exists(self.log_path):
                return
            current_size = os.path.getsize(self.log_path)
            if current_size == self.last_size:
                return

            new_events = []
            with open(self.log_path, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        new_events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            with self.lock:
                self.events = new_events
                self.last_size = current_size

            # Save GeoIP cache after reload
            self._save_cache()

        except Exception as e:
            print(f"Error reading log: {e}")

    def get_stats(self) -> dict:
        self.reload()
        with self.lock:
            events = list(self.events)

        unique_ips = set()
        login_attempts = 0
        login_successes = 0
        commands_executed = 0
        files_downloaded = 0
        sessions = set()
        passwords = defaultdict(int)
        usernames = defaultdict(int)
        ip_counts = defaultdict(int)
        ip_geo = {}
        timeline = defaultdict(int)
        recent_events = []
        commands_list = []

        for event in events:
            eid = event.get("eventid", "")
            src_ip = event.get("src_ip", "")
            ts = event.get("timestamp", "")
            sid = event.get("session", "")

            if ts:
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    timeline[dt.strftime("%Y-%m-%d %H:00")] += 1
                except (ValueError, TypeError):
                    pass

            if eid == "cowrie.session.connect":
                unique_ips.add(src_ip)
                ip_counts[src_ip] += 1
                sessions.add(sid)
                if src_ip and src_ip not in ip_geo:
                    ip_geo[src_ip] = get_geoip(src_ip)
                recent_events.append({
                    "type": "connection",
                    "message": f"New connection from {src_ip}",
                    "timestamp": ts, "ip": src_ip
                })

            elif eid == "cowrie.login.failed":
                login_attempts += 1
                u = event.get("username", "?")
                p = event.get("password", "?")
                passwords[p] += 1
                usernames[u] += 1
                recent_events.append({
                    "type": "login_failed",
                    "message": f"Failed: {u}/{p} from {src_ip}",
                    "timestamp": ts, "ip": src_ip
                })

            elif eid == "cowrie.login.success":
                login_attempts += 1
                login_successes += 1
                u = event.get("username", "?")
                p = event.get("password", "?")
                passwords[p] += 1
                usernames[u] += 1
                recent_events.append({
                    "type": "login_success",
                    "message": f"SUCCESS: {u}/{p} from {src_ip}",
                    "timestamp": ts, "ip": src_ip
                })

            elif eid in ("cowrie.command.input", "cowrie.command.failed"):
                commands_executed += 1
                cmd = event.get("input", "?")
                commands_list.append({"command": cmd, "ip": src_ip, "timestamp": ts})
                recent_events.append({
                    "type": "command",
                    "message": f"$ {cmd}  (from {src_ip})",
                    "timestamp": ts, "ip": src_ip
                })

            elif eid == "cowrie.session.file_download":
                files_downloaded += 1
                url = event.get("url", event.get("outfile", "?"))
                recent_events.append({
                    "type": "download",
                    "message": f"Download: {url} from {src_ip}",
                    "timestamp": ts, "ip": src_ip
                })

        sorted_pw = sorted(passwords.items(), key=lambda x: -x[1])[:15]
        sorted_user = sorted(usernames.items(), key=lambda x: -x[1])[:15]
        sorted_ips = sorted(ip_counts.items(), key=lambda x: -x[1])[:20]
        sorted_tl = sorted(timeline.items())[-48:]
        recent_events = recent_events[-100:][::-1]

        country_counts = defaultdict(int)
        for ip, count in ip_counts.items():
            geo = ip_geo.get(ip, {})
            country_counts[geo.get("country", "Unknown")] += count
        sorted_countries = sorted(country_counts.items(), key=lambda x: -x[1])[:20]

        attack_map = []
        for ip, count in sorted_ips:
            geo = ip_geo.get(ip, {})
            if geo.get("lat") and geo.get("lon"):
                attack_map.append({
                    "ip": ip, "lat": geo["lat"], "lon": geo["lon"],
                    "country": geo.get("country", "?"),
                    "city": geo.get("city", "?"),
                    "count": count
                })

        return {
            "summary": {
                "unique_ips": len(unique_ips),
                "login_attempts": login_attempts,
                "login_successes": login_successes,
                "commands_executed": commands_executed,
                "files_downloaded": files_downloaded,
                "total_sessions": len(sessions),
            },
            "top_passwords": [{"password": p, "count": c} for p, c in sorted_pw],
            "top_usernames": [{"username": u, "count": c} for u, c in sorted_user],
            "top_ips": [{"ip": ip, "count": c, "geo": ip_geo.get(ip, {})} for ip, c in sorted_ips],
            "countries": [{"country": c, "count": n} for c, n in sorted_countries],
            "timeline": [{"time": t, "count": c} for t, c in sorted_tl],
            "recent_events": recent_events,
            "attack_map": attack_map,
            "commands": commands_list[-50:][::-1],
        }


class DashboardHandler(SimpleHTTPRequestHandler):
    analyzer = None
    dashboard_dir = None

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self.serve_file("index.html", "text/html")
        elif path == "/api/stats":
            self.serve_json(self.analyzer.get_stats())
        elif path == "/api/health":
            self.serve_json({"status": "ok", "log": self.analyzer.log_path})
        else:
            super().do_GET()

    def serve_file(self, filename, content_type):
        filepath = os.path.join(self.dashboard_dir, filename)
        try:
            with open(filepath, "r") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content.encode())
        except FileNotFoundError:
            self.send_error(404, f"Not found: {filename}")

    def serve_json(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())


def main():
    parser = argparse.ArgumentParser(description="Sentinel-Trap Dashboard")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--log", type=str, default=DEFAULT_LOG_PATH, help="Path to cowrie.json")
    parser.add_argument("--clear", action="store_true", help="Clear all cached data and exit")
    args = parser.parse_args()

    cache_path = CACHE_FILE

    if args.clear:
        if os.path.exists(cache_path):
            os.remove(cache_path)
            print("Cache cleared.")
        else:
            print("No cache to clear.")
        return

    analyzer = LogAnalyzer(args.log, cache_path)
    dashboard_dir = os.path.dirname(os.path.abspath(__file__))
    DashboardHandler.analyzer = analyzer
    DashboardHandler.dashboard_dir = dashboard_dir
    os.chdir(dashboard_dir)

    server = HTTPServer(("0.0.0.0", args.port), DashboardHandler)

    print(f"""
  Sentinel-Trap Dashboard
  ─────────────────────────────────
  URL     : http://localhost:{args.port}
  API     : http://localhost:{args.port}/api/stats
  Log     : {args.log}
  Cache   : {cache_path}
  ─────────────────────────────────
  Press Ctrl+C to stop
    """)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()
