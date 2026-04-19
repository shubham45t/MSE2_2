import os
import json
import logging
import time
from datetime import datetime
from collections import defaultdict, deque
import requests
import socket
from dotenv import load_dotenv
from scapy.all import sniff, IP, TCP

# Load environment variables
load_dotenv()

# Configuration reading with defaults
MALICIOUS_IPS = set(os.getenv("MALICIOUS_IPS", "192.168.1.100").split(","))
SUSPICIOUS_PORTS = set([int(p) for p in os.getenv("SUSPICIOUS_PORTS", "4444,31337").split(",")])
TRUSTED_IPS = set(os.getenv("TRUSTED_IPS", "8.8.8.8,1.1.1.1").split(","))
ANOMALY_THRESHOLD = int(os.getenv("ANOMALY_THRESHOLD", 10))
RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW", 5)) # seconds
THREAT_API_URL = os.getenv("THREAT_API_URL", "https://api.abuseipdb.com/api/v2/check")
API_KEY = os.getenv("API_KEY", "")
LOG_FILE_PATH = os.getenv("LOG_FILE_PATH", "/app/logs/alerts.json")
BLOCKED_IPS_PATH = "/app/logs/blocked_ips.json"

def is_local_ip(ip):
    return ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.") or ip in ("127.0.0.1", "localhost", "::1")

def get_self_ips():
    ips = set(["127.0.0.1", "localhost", "::1"])
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return ips

SELF_IPS = get_self_ips()

def is_self_ip(ip):
    return ip in SELF_IPS

def is_trusted_ip(ip):
    return ip in TRUSTED_IPS

# Ensure log directory exists
os.makedirs(os.path.dirname(LOG_FILE_PATH), exist_ok=True)

class JSONFileLogger:
    def __init__(self, filepath):
        self.filepath = filepath
    
    def log(self, severity, message, attack_type, geo, src_ip, dst_ip, src_port=None, dst_port=None, details=None):
        """Append a structured JSON record to the file"""
        record = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "severity": severity,
            "message": message,
            "attack_type": attack_type,
            "geo": geo,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "details": details or {}
        }
        
        # We append as a newline-delimited JSON so it's easier to tail
        try:
            with open(self.filepath, "a") as f:
                f.write(json.dumps(record) + "\n")
        except Exception as e:
            print(f"[ERROR] failed to write to log file: {e}")

class NIDS:
    def __init__(self):
        self.ip_traffic = defaultdict(deque)
        self.port_counts = defaultdict(int)
        self.scanned_ports = defaultdict(set)
        self.geo_cache = {}
        self.blocked_ips = set()
        self.last_alert_time = defaultdict(float)
        self.logger = JSONFileLogger(LOG_FILE_PATH)
        self._load_blocked_ips()
        
    def _load_blocked_ips(self):
        if os.path.exists(BLOCKED_IPS_PATH):
            try:
                with open(BLOCKED_IPS_PATH, "r") as f:
                    ips = json.load(f)
                    self.blocked_ips.update(ips)
            except Exception as e:
                print(f"[ERROR] failed to load blocked IPS: {e}")

    def get_geo(self, ip):
        """Lookup IP geolocation and cache result"""
        if is_local_ip(ip):
            return "Local", "Local Network"
        if ip not in self.geo_cache:
            try:
                r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2).json()
                self.geo_cache[ip] = (r.get("city", "Unknown"), r.get("country", "Unknown"))
            except Exception:
                self.geo_cache[ip] = ("Unknown", "Unknown")
        city, country = self.geo_cache[ip]
        if city == "Unknown" and country == "Unknown":
            return "Unknown", "Unknown"
        return f"{city}, {country}"

    def auto_block(self, ip):
        """Automatically block an attacking IP using iptables"""
        if ip in self.blocked_ips or is_self_ip(ip) or is_trusted_ip(ip):
            if is_self_ip(ip) or is_trusted_ip(ip):
                print(f"[🛡️ AUTO-RESPONSE] Ignored block for host/trusted IP ({ip})")
            return False
            
        try:
            os.system(f"iptables -I INPUT 1 -s {ip} -j DROP")
            os.system(f"iptables -I OUTPUT 1 -d {ip} -j DROP")
            os.system(f"iptables -I FORWARD 1 -s {ip} -j DROP")
            os.system(f"iptables -I FORWARD 1 -d {ip} -j DROP")
            os.system(f"iptables -I DOCKER-USER 1 -s {ip} -j DROP")
            os.system(f"iptables -I DOCKER-USER 1 -d {ip} -j DROP")
            self.blocked_ips.add(ip)
            print(f"[🛡️ AUTO-RESPONSE] Blocked {ip} via iptables.")
            
            with open(BLOCKED_IPS_PATH, "w") as f:
                json.dump(list(self.blocked_ips), f)
            return True
        except Exception as e:
            print(f"[ERROR] Failed to block {ip}: {e}")
            return False

    def check_api(self, ip):
        """Check IP reputation using external API"""
        if not API_KEY:
            return False
            
        try:
            headers = {
                'Key': API_KEY,
                'Accept': 'application/json'
            }
            params = {
                'ipAddress': ip,
                'maxAgeInDays': 90
            }
            response = requests.get(THREAT_API_URL, headers=headers, params=params, timeout=5)
            if response.status_code == 200:
                data = response.json()
                if data.get("data", {}).get("abuseConfidenceScore", 0) > 50:
                    return True
        except Exception as e:
            print(f"[ERROR] API check failed: {e}")
        return False

    def trigger_alert(self, severity, message, attack_type, geo, src_ip, dst_ip, src_port=None, dst_port=None, reason=""):
        # Print to console
        print(f"[{severity}] {message} [{attack_type}] ({src_ip} -> {dst_ip}) Loc: {geo} - {reason}")
        # Log to structured JSON
        self.logger.log(
            severity=severity,
            message=message,
            attack_type=attack_type,
            geo=geo,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            details={"reason": reason}
        )

    def analyze_packet(self, packet):
        if not packet.haslayer(IP):
            return
        
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        # 1. Reduce False Positives & Ignore Already Blocked IPs
        if is_trusted_ip(src_ip) or is_trusted_ip(dst_ip):
            return

        src_port = None
        dst_port = None

        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport

        if src_ip in self.blocked_ips or dst_ip in self.blocked_ips:
            blocked_ip = src_ip if src_ip in self.blocked_ips else dst_ip
            now = time.time()
            if now - self.last_alert_time[blocked_ip] > 5:
                self.last_alert_time[blocked_ip] = now
                geo_info = self.get_geo(blocked_ip)
                geo_str = f"{geo_info[0]}, {geo_info[1]}" if isinstance(geo_info, tuple) else geo_info
                self.trigger_alert("CRITICAL", "Blocked IP Traffic Dropped", "Blocked IP", geo_str, src_ip, dst_ip, src_port, dst_port, "Traffic arriving from or sent to a globally blocked IP.")
            return

        # Ignore all local loopback traffic entirely to prevent internal service noise
        if src_ip == "127.0.0.1" and dst_ip == "127.0.0.1":
            return

        # Flags
        local_detected = False
        api_verified = False
        reasons = []
        attack_type = "Unknown"

        # Local Detection Rules
        if src_ip in MALICIOUS_IPS or dst_ip in MALICIOUS_IPS:
            reasons.append(f"IP in blocklist")
            attack_type = "Malicious IP"
            local_detected = True

        if src_port in SUSPICIOUS_PORTS or dst_port in SUSPICIOUS_PORTS:
            reasons.append(f"Suspicious port usage")
            attack_type = "Suspicious Port"
            local_detected = True

        # Time-based rate-limiting per IP
        now = time.time()
        self.ip_traffic[src_ip].append(now)
        while self.ip_traffic[src_ip] and self.ip_traffic[src_ip][0] < now - RATE_LIMIT_WINDOW:
            self.ip_traffic[src_ip].popleft()

        ip_count = len(self.ip_traffic[src_ip])
        if ip_count > ANOMALY_THRESHOLD:
            reasons.append(f"High traffic anomaly from IP (> {ANOMALY_THRESHOLD} in {RATE_LIMIT_WINDOW}s)")
            if attack_type == "Unknown":
                if dst_port == 22:
                    attack_type = "SSH Brute Force"
                elif dst_port in (80, 443):
                    attack_type = "HTTP Flood"
                else:
                    attack_type = "Brute Force / DoS"
            local_detected = True

        if dst_port:
            self.scanned_ports[src_ip].add(dst_port)
            if len(self.scanned_ports[src_ip]) > 5: # aggressive threshold mapping to port scan
                if "Port Scan detected" not in reasons:
                    reasons.append("Port Scan detected")
                attack_type = "Port Scan"
                local_detected = True

        # API Verification & Alert Generation
        if local_detected:
            # Get Geo
            geo_info = self.get_geo(src_ip)
            if isinstance(geo_info, tuple):
                geo_str = f"{geo_info[0]}, {geo_info[1]}"
            else:
                geo_str = geo_info
                
            severity = "LOW"
            if len(reasons) > 1:
                severity = "MEDIUM"
                
            # Elevate severity based on attack type or anomaly repetition
            if ip_count > ANOMALY_THRESHOLD * 2:
                severity = "MEDIUM"
                reasons.append("Repeated anomaly")
                
            if attack_type in ("Port Scan", "SSH Brute Force", "HTTP Flood", "Suspicious Port"):
                severity = "HIGH"
                
            # Threat API Verify
            if self.check_api(src_ip) or self.check_api(dst_ip):
                api_verified = True
                severity = "CRITICAL"
                reasons.append("AbuseIPDB score > 50")
                attack_type = "Malicious IP"

            self.trigger_alert(severity, "Threat Detected", attack_type, geo_str, src_ip, dst_ip, src_port, dst_port, ", ".join(reasons))
            
            # Auto-Response Block
            if severity in ("HIGH", "CRITICAL"):
                self.auto_block(src_ip)

    def analyze_packet_safe(self, packet):
        try:
            self.analyze_packet(packet)
        except Exception as e:
            print(f"[ERROR] Exception processing packet: {e}")

def start_nids():
    print("🚀 NIDS Started with DevSecOps logging & Auto-Response")
    print(f"Logging to: {LOG_FILE_PATH}")
    print("Press Ctrl+C to stop\n")
    nids = NIDS()
    sniff(iface=["eth0", "lo"], prn=nids.analyze_packet_safe, store=0)

if __name__ == "__main__":
    start_nids()
