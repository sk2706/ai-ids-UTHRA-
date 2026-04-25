from scapy.all import AsyncSniffer, IP, IPv6, TCP
import time
from blockchain import Blockchain

traffic_data = {
    "Normal": 0,
    "Attack": 0
}

blocked_ips = set()
packet_count = 0
start_time = time.time()

sniffer = None
blockchain = Blockchain()

# Prevent duplicate logs
already_detected_ips = set()


# -----------------------------
# (OPTIONAL) REAL PACKET ANALYSIS
# -----------------------------
def analyze_packet(packet):
    global packet_count
    packet_count += 1

    # For demo → treat everything as normal
    traffic_data["Normal"] += 1


# -----------------------------
# DEMO TRIGGERS (IMPORTANT)
# -----------------------------
def trigger_demo_attack():
    traffic_data["Attack"] += 10
    blocked_ips.add("192.168.0.100")
    blockchain.add_block("🚨 Demo Attack Detected (Simulated)")


def trigger_suspicious_site():
    traffic_data["Attack"] += 5
    blockchain.add_block("⚠ Suspicious Website Access (Drug/Porn)")


# -----------------------------
# SNIFFER
# -----------------------------
def start_sniffing(interface):
    global sniffer

    if sniffer is None:
        sniffer = AsyncSniffer(
            iface=interface,
            prn=analyze_packet,
            store=False
        )
        sniffer.start()


# -----------------------------
# DATA FUNCTIONS
# -----------------------------
def get_traffic_data():
    return traffic_data


def get_blocked_ips():
    return list(blocked_ips)


def get_packet_rate():
    elapsed = time.time() - start_time
    if elapsed <= 0:
        return 0
    return round(packet_count / elapsed, 2)


def get_blockchain_logs():
    return blockchain.export_logs()