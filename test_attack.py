from scapy.all import IP, TCP, Ether, sendp
import time

print("🛡️ DevSecOps IDS Testing Script 🛡️")
print("We must *spoof* an external IP address (like 203.0.113.5) because the IDS was correctly upgraded to ignore internal-to-internal traffic (False Positive Reduction).\n")

# 1. Simulate an HTTP Flood (Targeting Port 80)
print("[+] Simulating HTTP Flood from 141.98.11.11 -> 10.66.69.48 on Port 80")
for i in range(15):
    # Sends 15 rapid TCP packets in succession to trigger the >10 threshold
    pkt = Ether(dst="00:0c:29:cf:4f:80") / IP(src="141.98.11.11", dst="10.66.69.48") / TCP(dport=80, sport=1024+i)
    sendp(pkt, iface="eth0", verbose=0)

print("[✓] HTTP Flood Sent. Check the dashboard!")
time.sleep(2)

# 2. Simulate a Port Scan (Targeting multiple ports)
print("\n[+] Simulating Port Scan from 198.51.100.99 -> 10.66.69.48")
for port in range(1, 25):
    # Sends packets to 24 different ports to trigger the >20 unique port scan threshold
    pkt = Ether(dst="00:0c:29:cf:4f:80") / IP(src="198.51.100.99", dst="10.66.69.48") / TCP(dport=port, sport=55555)
    sendp(pkt, iface="eth0", verbose=0)

print("[✓] Port Scan Sent. Check the dashboard!")
