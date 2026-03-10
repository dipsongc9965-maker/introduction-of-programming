def load_firewall_rules():
    allow_rules = [
        {"ip": "192.168.1.10", "port": 80, "protocol": "TCP"},
        {"ip": "172.16.0.7", "port": 22, "protocol": "TCP"},
        {"ip": "192.168.1.50", "port": 443, "protocol": "TCP"},
        {"ip": "192.168.1.15", "port": "ANY", "protocol": "UDP"},
        {"ip": "192.168.1.20", "port": 21, "protocol": "TCP"},
        {"ip": "10.1.1.5", "port": 53, "protocol": "UDP"},
        {"ip": "172.16.1.10", "port": 8080, "protocol": "TCP"},
        {"ip": "192.168.2.25", "port": 110, "protocol": "TCP"},
        {"ip": "10.0.0.12", "port": 25, "protocol": "TCP"}
    ]

    block_rules = [
        {"ip": "ANY", "port": 23, "protocol": "TCP"},
        {"ip": "10.0.0.5", "port": "ANY", "protocol": "UDP"},
        {"ip": "ANY", "port": 445, "protocol": "TCP"},
        {"ip": "192.168.1.100", "port": 3389, "protocol": "TCP"},
        {"ip": "ANY", "port": 5900, "protocol": "TCP"},
        {"ip": "172.16.0.50", "port": "ANY", "protocol": "TCP"},
        {"ip": "ANY", "port": 69, "protocol": "UDP"},
        {"ip": "10.10.10.10", "port": 1433, "protocol": "TCP"}
    ]

    rules = [
        {"ip": r["ip"], "port": r["port"], "protocol": r["protocol"], "action": "ALLOW"}
        for r in allow_rules
    ]

    rules += [
        {"ip": r["ip"], "port": r["port"], "protocol": r["protocol"], "action": "BLOCK"}
        for r in block_rules
    ]

    return rules


def check_packet(ip, port, protocol):
    rules = load_firewall_rules()
    for rule in rules:
        ip_match = (rule["ip"] == ip or rule["ip"] == "ANY")
        port_match = (rule["port"] == port or rule["port"] == "ANY")
        protocol_match = (rule["protocol"] == protocol)

        if ip_match and port_match and protocol_match:
            return rule["action"]

    return "ALLOW"


if _name_ == "_main_":
    print("=== Firewall Protection System ===")

    ip_address = input("Enter IP Address: ")

    port_input = input("Enter Port Number (or ANY): ").upper()
    if port_input == "ANY":
        port_number = "ANY"
    else:
        port_number = int(port_input)

    protocol_type = input("Enter Protocol (TCP/UDP): ").upper()

    decision = check_packet(ip_address, port_number, protocol_type)

    print("\n--- Firewall Decision ---")
    print(f"Status  : {decision}")
    print(
        "Reason  : Traffic matches allowed rules or no blocking rule found."
        if decision == "ALLOW"
        else "Reason  : Traffic violates firewall security rules."
    )

    print("\nFirewall processing completed.")
