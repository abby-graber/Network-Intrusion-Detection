from scapy.all import IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap
import random

try:
    from . import config
except ImportError:
    import config

# Deterministic output
CAPTURE_DIR = config.CAPTURE_DIR

def new_rng():
    """Fresh seeded generator, so each capture is reproducible on its own."""
    return random.Random(config.CAPTURE_SEED)


def tcp_handshake(client_ip, server_ip, server_port, start_time, rng):

    client_port = rng.randint(1024, 65535)

    syn = IP(src=client_ip, dst=server_ip) / TCP( # type: ignore
        sport=client_port,
        dport=server_port,
        flags="S",
        seq=1000
    )
    syn.time = start_time

    syn_ack = IP(src=server_ip, dst=client_ip) / TCP(
        sport=server_port,
        dport=client_port,
        flags="SA",
        seq=2000,
        ack=1001
    )
    syn_ack.time = start_time + 0.05

    ack = IP(src=client_ip, dst=server_ip) / TCP(
        sport=client_port,
        dport=server_port,
        flags="A",
        seq=1001,
        ack=2001
    )
    ack.time = start_time + 0.10

    return [syn, syn_ack, ack], client_port


def generate_normal_traffic():
    """
    Simulates:
    - DNS queries
    - HTTP requests
    - HTTPS connections
    - SSH connections
    """

    print("Generating normal traffic...")

    packets = []

    client = "192.168.1.100"

    dns_server = "8.8.8.8"
    web_server = "192.168.1.10"
    ssh_server = "192.168.1.20"

    rng = new_rng()
    current_time = float(config.START_TIME)

    
    # DNS Queries
   
    domains = [
        "google.com",
        "github.com",
        "stackoverflow.com",
        "microsoft.com"
    ]

    for domain in domains:

        dns_query = (
            IP(src=client, dst=dns_server) # type: ignore
            /
            UDP(
                sport=rng.randint(1024, 65535),
                dport=53
            )
            /
            DNS(
                rd=1,
                qd=DNSQR(qname=domain)
            )
        )

        dns_query.time = current_time
        packets.append(dns_query)

        current_time += 2

    
    # HTTP Connections
    for _ in range(3):

        handshake, client_port = tcp_handshake(
            client,
            web_server,
            80,
            current_time,
            rng
        )

        packets.extend(handshake)

        http_request = (
            IP(src=client, dst=web_server)
            /
            TCP(
                sport=client_port,
                dport=80,
                flags="PA"
            )
            /
            Raw(
                load=(
                    "GET / HTTP/1.1\r\n"
                    "Host: example.com\r\n"
                    "\r\n"
                )
            )
        )

        http_request.time = current_time + 0.15

        packets.append(http_request)

        current_time += 5

    
    # HTTPS Connections
    for _ in range(3):

        handshake, _ = tcp_handshake(
            client,
            web_server,
            443,
            current_time,
            rng
        )

        packets.extend(handshake)

        current_time += 8

    # SSH Connections
    for _ in range(2):

        handshake, _ = tcp_handshake(
            client,
            ssh_server,
            22,
            current_time,
            rng
        )

        packets.extend(handshake)

        current_time += 10

    output_file = CAPTURE_DIR / "normal_traffic.pcap"
    wrpcap(str(output_file), packets)


    print(f"Saved: {output_file}")


def generate_monitoring_traffic():
    
    print("Generating monitoring traffic...")

    packets = []

    monitor_server = "192.168.1.200"

    hosts = [
        "192.168.1.10",
        "192.168.1.20",
        "192.168.1.30"
    ]

    monitored_ports = [
        22,
        80,
        443,
        3306
    ]

    rng = new_rng()
    current_time = float(config.START_TIME)


    for cycle in range(5):

        for host in hosts:

            for port in monitored_ports:

                handshake, _ = tcp_handshake(
                    monitor_server,
                    host,
                    port,
                    current_time,
                    rng
                )

                packets.extend(handshake)

                current_time += 1

    # regular monitoring interval   
    output_file = CAPTURE_DIR / "monitoring_traffic.pcap"

    wrpcap(str(output_file), packets)

    print(f"Saved: {output_file}")


def generate_port_scan_traffic():
    
    print("Generating port scan traffic...")

    packets = []

    attacker = "192.168.1.150"
    target = "192.168.1.10"

    ports = [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        135,
        139,
        143,
        443,
        445,
        993,
        995,
        1433,
        3306,
        3389,
        8080
    ]

    rng = new_rng()
    current_time = float(config.START_TIME)

    for port in ports:

        syn = (
            IP(
                src=attacker,
                dst=target
            )
        
            TCP(
                sport=rng.randint(1024, 65535),
                dport=port,
                flags="S"
            )
        )

        syn.time = current_time

        packets.append(syn)

        # low-and-slow behavior
        current_time += 2

    output_file = CAPTURE_DIR / "port_scan_traffic.pcap"

    wrpcap(str(output_file), packets)

    print(f"Saved: {output_file}")


def main():

    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

    generate_normal_traffic()
    generate_monitoring_traffic()
    generate_port_scan_traffic()

    print("\nAll traffic datasets generated.")
    print("\nOutput files:")
    print(" - normal_traffic.pcap")
    print(" - monitoring_traffic.pcap")
    print(" - port_scan_traffic.pcap")


if __name__ == "__main__":
    main()