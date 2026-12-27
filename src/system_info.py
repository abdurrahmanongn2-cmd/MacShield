
import platform
import socket


def get_system_info():

    info = {
        "operating_system": platform.system(),
        "os_version": platform.mac_ver()[0],
        "architecture": platform.machine(),
        "computer_name": socket.gethostname(),
        "python_version": platform.python_version()
    }

    print("\n[SYSTEM INFORMATION]")
    print("-" * 45)

    for key, value in info.items():
        print(f"{key}: {value}")

    return info
