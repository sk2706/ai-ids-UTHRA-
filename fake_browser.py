from scapy.all import IP, TCP, send

target = "192.168.0.6"

packet = IP(dst=target) / TCP(dport=8888)
send(packet, verbose=0)

print("⚠ Fake suspicious site accessed")