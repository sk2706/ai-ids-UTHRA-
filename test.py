from scapy.all import get_windows_if_list

interfaces = get_windows_if_list()

for iface in interfaces:
    print(f"Name: {iface['name']}")
    print(f"Description: {iface['description']}")
    print(f"GUID: {iface['guid']}")
    print("-" * 50)