# traffic_generator.py

from scapy.all import *
import random
import time
import os

CAPTURE_DIR = "../captures/wireshark"

os.makedirs(CAPTURE_DIR, exist_ok=True)


def tcp_handshake(client_ip, server_ip, server_port, start_time):
    """
    Simulate a TCP 3-way handshake.
    Returns packet list.
    """

    client_port = random.randint(1024, 65535)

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

    current_time = time.time()

    # -------------------------
    # DNS Queries
    # -------------------------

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
                sport=random.randint(1024, 65535),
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

    # -------------------------
    # HTTP Connections
    # -------------------------

    for _ in range(3):

        handshake, client_port = tcp_handshake(
            client,
            web_server,
            80,
            current_time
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

    # -------------------------
    # HTTPS Connections
    # -------------------------

    for _ in range(3):

        handshake, _ = tcp_handshake(
            client,
            web_server,
            443,
            current_time
        )

        packets.extend(handshake)

        current_time += 8

    # -------------------------
    # SSH Connections
    # -------------------------

    for _ in range(2):

        handshake, _ = tcp_handshake(
            client,
            ssh_server,
            22,
            current_time
        )

        packets.extend(handshake)

        current_time += 10

    output_file = os.path.join(
        CAPTURE_DIR,
        "normal_traffic.pcap"
    )

    wrpcap(output_file, packets)

    print(f"Saved: {output_file}")


def generate_monitoring_traffic():
    """
    Simulates a monitoring server checking
    hosts and services at regular intervals.
    """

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

    current_time = time.time()

    # Simulate monitoring cycle repeated
    # several times

    for cycle in range(5):

        for host in hosts:

            for port in monitored_ports:

                handshake, _ = tcp_handshake(
                    monitor_server,
                    host,
                    port,
                    current_time
                )

                packets.extend(handshake)

                current_time += 1

        # regular monitoring interval
        current_time += 60

    output_file = os.path.join(
        CAPTURE_DIR,
        "monitoring_traffic.pcap"
    )

    wrpcap(output_file, packets)

    print(f"Saved: {output_file}")


def generate_port_scan_traffic():
    """
    Low-and-slow SYN port scan.

    One probe every 2 seconds.
    """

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

    current_time = time.time()

    for port in ports:

        syn = (
            IP(
                src=attacker,
                dst=target
            )
            /
            TCP(
                sport=random.randint(1024, 65535),
                dport=port,
                flags="S"
            )
        )

        syn.time = current_time

        packets.append(syn)

        # low-and-slow behavior
        current_time += 2

    output_file = os.path.join(
        CAPTURE_DIR,
        "port_scan_traffic.pcap"
    )

    wrpcap(output_file, packets)

    print(f"Saved: {output_file}")


def main():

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