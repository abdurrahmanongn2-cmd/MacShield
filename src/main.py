
from system_info import get_system_info
from port_scanner import scan_local_ports
from firewall import check_firewall
from report_generator import generate_report
from security_score import calculate_security_score


def main():

    print("\n")
    print("=" * 55)
    print("             MACSHIELD SECURITY TOOL")
    print("=" * 55)

    # System information
    system_info = get_system_info()

    # Local port scan
    port_findings = scan_local_ports()

    # Firewall check
    firewall_status = check_firewall()

    # Security score
    security_result = calculate_security_score(
        port_findings,
        firewall_status
    )

    print("\n[SECURITY SCORE]")
    print("-" * 45)

    print(
        f"MacShield Score: "
        f"{security_result['score']}/100"
    )

    if security_result["deductions"]:

        print("\nScore deductions:")

        for item in security_result["deductions"]:

            print(
                f"- {item['reason']}: "
                f"-{item['points']} points"
            )

    else:
        print("No deductions.")

    # Generate JSON and HTML reports
    generate_report(
        system_info,
        port_findings,
        firewall_status,
        security_result
    )

    print("\n")
    print("=" * 55)
    print("          MACSHIELD SCAN COMPLETED")
    print("=" * 55)


if __name__ == "__main__":
    main()
