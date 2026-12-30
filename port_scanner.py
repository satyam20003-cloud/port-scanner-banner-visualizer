import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# Common TCP ports and their typical services / security notes
COMMON_PORTS = {
    21: ("FTP", "Check for anonymous login or unencrypted credentials."),
    22: ("SSH", "Ensure key-based auth and disable root login."),
    23: ("Telnet", "Insecure plaintext protocol; replace with SSH."),
    25: ("SMTP", "Verify relay restrictions and TLS enforcement."),
    53: ("DNS", "Check for zone transfer misconfigurations."),
    80: ("HTTP", "Unencrypted web traffic; prefer HTTPS."),
    110: ("POP3", "Plaintext mail retrieval; prefer POP3S (995)."),
    135: ("MSRPC", "Restrict exposure outside trusted LAN segments."),
    139: ("NetBIOS", "Legacy Windows sharing; keep firewalled."),
    143: ("IMAP", "Plaintext mail access; prefer IMAPS (993)."),
    443: ("HTTPS", "Verify TLS version and certificate validity."),
    445: ("SMB", "High-value target; disable SMBv1 and restrict access."),
    1433: ("MSSQL", "Database port; never expose directly to the internet."),
    3306: ("MySQL", "Database port; bind to localhost or internal VLAN."),
    3389: ("RDP", "Remote Desktop; enforce NLA and VPN access."),
    5432: ("PostgreSQL", "Database port; restrict with firewall rules."),
    5900: ("VNC", "Remote screen sharing; tunnel over SSH/VPN."),
    6379: ("Redis", "Often unauthenticated by default; keep internal."),
    8000: ("HTTP-Alt", "Common dev/local web server port."),
    8080: ("HTTP-Proxy", "Alternate web/proxy port; check admin panels."),
}

TIMEOUT = 0.8
MAX_THREADS = 20


def grab_banner(target_ip, port):
    """Attempt to read a brief service banner from an open TCP port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            s.connect((target_ip, port))

            # Send a minimal HTTP probe for web ports to encourage a response
            if port in (80, 8000, 8080):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")

            data = s.recv(1024)
            banner = data.decode(errors="ignore").strip().splitlines()
            return banner[0][:80] if banner else "No banner returned"
    except Exception:
        return "No banner returned"


def scan_port(target_ip, port):
    """Check if a single TCP port is open and return details."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(TIMEOUT)
        result = s.connect_ex((target_ip, port))
        if result == 0:
            service, note = COMMON_PORTS.get(port, ("Unknown", "Review service necessity."))
            banner = grab_banner(target_ip, port)
            return {
                "port": port,
                "service": service,
                "banner": banner,
                "note": note,
            }
    return None


def main():
    print("=== Port Scanner & Service Banner Visualizer ===")
    print("Note: Only scan localhost (127.0.0.1) or systems you own/have permission to test.\n")

    target_input = input("Enter target host (press Enter for 127.0.0.1): ").strip()
    target_host = target_input if target_input else "127.0.0.1"

    try:
        target_ip = socket.gethostbyname(target_host)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target_host}")
        return

    start_time = datetime.now()
    print(f"\n[*] Scanning {target_host} ({target_ip}) across {len(COMMON_PORTS)} common TCP ports...")

    open_ports = []
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = {executor.submit(scan_port, target_ip, port): port for port in sorted(COMMON_PORTS)}
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])
    elapsed = (datetime.now() - start_time).total_seconds()

    print("\n=== Scan Summary ===")
    print(f"Target       : {target_host} ({target_ip})")
    print(f"Timestamp    : {start_time.isoformat(timespec='seconds')}")
    print(f"Elapsed Time : {elapsed:.2f} seconds")
    print(f"Open Ports   : {len(open_ports)}\n")

    if not open_ports:
        print("[OK] No common TCP ports are currently open on this target.")
        print("Tip: To test banner grabbing locally, run 'python -m http.server 8000' in another terminal.")
        return

    print(f"{'PORT':<8} {'SERVICE':<12} {'BANNER'}")
    print("-" * 70)
    for item in open_ports:
        print(f"{item['port']:<8} {item['service']:<12} {item['banner']}")

    print("\n=== Basic Security Notes ===")
    for item in open_ports:
        print(f"- Port {item['port']} ({item['service']}): {item['note']}")


if __name__ == "__main__":
    main()