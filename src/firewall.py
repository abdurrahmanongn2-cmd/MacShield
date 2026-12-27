
import subprocess


def check_firewall():

    print("\n[FIREWALL SECURITY CHECK]")
    print("-" * 45)

    try:
        result = subprocess.run(
            [
                "sudo",
                "-n",
                "/usr/libexec/ApplicationFirewall/socketfilterfw",
                "--getglobalstate"
            ],
            capture_output=True,
            text=True,
            timeout=5
        )

        output = result.stdout.strip().lower()

        if "enabled" in output:
            status = "ACTIVE"
            print("[ACTIVE] macOS Firewall is enabled")

        elif "disabled" in output:
            status = "DISABLED"
            print("[WARNING] macOS Firewall is disabled")

        else:
            status = "UNKNOWN"
            print("[UNKNOWN] Firewall status unavailable")
            print(result.stdout)
            print(result.stderr)

        return status

    except subprocess.TimeoutExpired:
        print("[UNKNOWN] Firewall check timed out")
        return "UNKNOWN"

    except Exception as error:
        print("[ERROR]", error)
        return "UNKNOWN"


if __name__ == "__main__":
    check_firewall()
