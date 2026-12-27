# 🛡️ MacShield – macOS Security Scanner

**MacShield** is a beginner-friendly Python-based security scanning tool developed for macOS. It performs basic local security checks and generates HTML and JSON reports.

The project is designed to help users understand their system's security status through simple, readable scan results.

## ✨ Features

- **System Information:** Detects operating system, version, architecture, hostname, and Python version.
- **Local Port Scanner:** Checks selected TCP ports on `127.0.0.1`.
- **Process Detection:** Identifies processes associated with detected listening ports.
- **Risk Analysis:** Assigns heuristic risk labels to detected services.
- **Firewall Check:** Checks the macOS Application Firewall status.
- **Report Generation:** Creates HTML and JSON security reports.
- **Bilingual Reports:** Supports Turkish and English.
- **Dashboard:** Displays scan results with a visual risk distribution chart.

## 🧰 Technologies

- Python
- Socket
- Subprocess
- Platform
- HTML
- CSS
- JavaScript
- JSON
- Git & GitHub

## 📁 Project Structure

```text
MacShield/
├── src/
│   ├── main.py
│   ├── system_info.py
│   ├── port_scanner.py
│   ├── risk_analyzer.py
│   ├── firewall.py
│   └── report_generator.py
├── reports/
├── tests/
├── .gitignore
└── README.md
```

## ⚙️ Installation

Clone the repository:

```bash
git clone https://github.com/abdurrahmanongn2-cmd/MacShield.git
cd MacShield
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

## ▶️ Usage

Run MacShield:

```bash
python src/main.py
```

The generated reports are saved in the `reports/` directory.

## 🔍 Security Notes

- The scanner checks selected TCP ports on the local machine (`127.0.0.1`).
- Risk labels are based on simple heuristic rules, not confirmed vulnerability assessments.
- An open port does not automatically indicate a security vulnerability.
- The firewall check reads the macOS Application Firewall status.
- MacShield does not automatically modify system security settings.

## 🚧 Future Improvements

- [ ] More detailed service detection
- [ ] Improved risk analysis
- [ ] Unit testing
- [ ] Network interface analysis
- [ ] Enhanced security dashboard
- [ ] Additional macOS security checks

## 👨‍💻 Developer

**Abdurrahman Öngün**

Computer Engineering Student

## 📜 License

This project is currently available for educational and portfolio purposes.
