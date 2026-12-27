
import socket
import subprocess
from risk_analyzer import analyze_port

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    5000: "Development Server",
    5432: "PostgreSQL",
    7000: "Development Service",
    8080: "HTTP Alternative"
}


def get_process(port):
    try:
        result = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"],
            capture_output=True,
            text=True
        )

        lines = result.stdout.strip().splitlines()

        if len(lines) > 1:
            return lines[1].split()[0]

        return "Unknown"

    except Exception:
        return "Unknown"


def scan_local_ports():

    print("\n[MACSHIELD SECURITY SCAN]")
    print("-" * 55)

    findings = []

    for port, service in COMMON_PORTS.items():

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)

        result = sock.connect_ex(("127.0.0.1", port))
        sock.close()

        if result == 0:

            process = get_process(port)
            risk, explanation = analyze_port(port, process)

            finding = {
                "port": port,
                "service": service,
                "process": process,
                "risk": risk,
                "analysis": explanation
            }

            findings.append(finding)

            print(f"\n[OPEN] Port: {port}")
            print(f"Service: {service}")
            print(f"Process: {process}")
            print(f"Risk: {risk}")
            print(f"Analysis: {explanation}")

    print("\n" + "-" * 55)
    print(f"Total Open Ports: {len(findings)}")

    return findings


if __name__ == "__main__":
    scan_local_ports()

