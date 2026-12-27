
from system_info import get_system_info
from port_scanner import scan_local_ports
from firewall import check_firewall
from report_generator import generate_report


def main():

    print("\n")
    print("=" * 55)
    print("             MACSHIELD SECURITY TOOL")
    print("=" * 55)

    system_info = get_system_info()

    port_findings = scan_local_ports()

    firewall_status = check_firewall()

    generate_report(
        system_info,
        port_findings,
        firewall_status
    )

    print("\n")
    print("=" * 55)
    print("          MACSHIELD SCAN COMPLETED")
    print("=" * 55)


if __name__ == "__main__":
    main()
