
import subprocess


def check_firewall():

    print("\n[FIREWALL SECURITY CHECK]")
    print("-" * 45)

    try:
        result = subprocess.run(
            [
                "sudo",
                "/usr/libexec/ApplicationFirewall/socketfilterfw",
                "--getglobalstate"
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        output = result.stdout.strip()

        if "enabled" in output.lower():
            status = "ACTIVE"
            print("[ACTIVE] macOS Firewall is enabled")

        elif "disabled" in output.lower():
            status = "DISABLED"
            print("[WARNING] macOS Firewall is disabled")

        else:
            status = "UNKNOWN"
            print("[UNKNOWN] Firewall status unavailable")
            print(output)

        return status

    except Exception as error:
        print("[ERROR]", error)
        return "ERROR"


if __name__ == "__main__":
    check_firewall()
