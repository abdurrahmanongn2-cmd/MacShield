
import json
import os
import html
from datetime import datetime
from collections import Counter


def generate_report(system_info, port_findings, firewall_status, security_result):

    os.makedirs("reports", exist_ok=True)

    scan_date = datetime.now().isoformat()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    score = security_result["score"]
    deductions = security_result["deductions"]

    # ==========================================
    # JSON REPORT
    # ==========================================

    report = {
        "project": "MacShield",
        "scan_date": scan_date,
        "system": system_info,
        "open_ports": port_findings,
        "firewall": firewall_status,
        "security_score": security_result
    }

    json_file = f"reports/macshield_{timestamp}.json"

    with open(json_file, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    # ==========================================
    # RISK ANALYSIS
    # ==========================================

    risks = Counter(
        finding.get("risk", "INFO")
        for finding in port_findings
    )

    high_count = risks.get("HIGH", 0)
    review_count = risks.get("REVIEW", 0)
    low_count = risks.get("LOW", 0)
    info_count = risks.get("INFO", 0)

    chart_data = json.dumps({
        "HIGH": high_count,
        "REVIEW": review_count,
        "LOW": low_count,
        "INFO": info_count
    })

    # ==========================================
    # SCORE COLOR
    # ==========================================

    if score >= 80:
        score_color = "safe"
        score_label = "GOOD / İYİ"
    elif score >= 50:
        score_color = "warning"
        score_label = "NEEDS ATTENTION / İNCELEME GEREKLİ"
    else:
        score_color = "danger"
        score_label = "CRITICAL / KRİTİK"

    # ==========================================
    # DEDUCTIONS
    # ==========================================

    deduction_rows = ""

    for item in deductions:

        reason = html.escape(str(item.get("reason", "-")))
        points = html.escape(str(item.get("points", 0)))

        deduction_rows += f"""
        <tr>
            <td>{reason}</td>
            <td class="danger">-{points}</td>
        </tr>
        """

    if not deduction_rows:
        deduction_rows = """
        <tr>
            <td colspan="2">No deductions / Puan kesintisi yok</td>
        </tr>
        """

    # ==========================================
    # PORT TABLE
    # ==========================================

    rows = ""

    for finding in port_findings:

        risk = html.escape(str(finding.get("risk", "INFO")))

        rows += f"""
        <tr>
            <td>{html.escape(str(finding.get("port", "-")))}</td>
            <td>{html.escape(str(finding.get("service", "-")))}</td>
            <td>{html.escape(str(finding.get("process", "-")))}</td>
            <td>
                <span class="risk {risk.lower()}">{risk}</span>
            </td>
            <td>{html.escape(str(finding.get("analysis", "-")))}</td>
        </tr>
        """

    if not rows:
        rows = """
        <tr>
            <td colspan="5">No open ports found / Açık port bulunamadı</td>
        </tr>
        """

    # ==========================================
    # SYSTEM INFORMATION
    # ==========================================

    system_rows = ""

    for key, value in system_info.items():

        system_rows += f"""
        <tr>
            <td>{html.escape(str(key))}</td>
            <td>{html.escape(str(value))}</td>
        </tr>
        """

    # ==========================================
    # FIREWALL STATUS
    # ==========================================

    if firewall_status == "ACTIVE":
        firewall_class = "safe"
        firewall_tr = "ETKİN"
        firewall_en = "ACTIVE"

    elif firewall_status == "DISABLED":
        firewall_class = "danger"
        firewall_tr = "DEVRE DIŞI"
        firewall_en = "DISABLED"

    else:
        firewall_class = "warning"
        firewall_tr = "BİLİNMİYOR"
        firewall_en = "UNKNOWN"

    # ==========================================
    # HTML DASHBOARD
    # ==========================================

    html_content = f"""
<!DOCTYPE html>
<html lang="tr">

<head>

<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>MacShield Security Dashboard</title>

<style>

:root {{
    --background: #050807;
    --panel: #0b1510;
    --border: #14532d;
    --green: #39ff88;
    --light-green: #bbf7d0;
    --muted: #6b9b7a;
    --red: #ff5252;
    --yellow: #facc15;
    --blue: #60a5fa;
}}

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    padding: 30px;
    background: var(--background);
    color: var(--light-green);
    font-family: "Courier New", monospace;
}}

.container {{
    max-width: 1200px;
    margin: auto;
}}

header {{
    border-bottom: 1px solid var(--border);
    padding-bottom: 25px;
    margin-bottom: 30px;
}}

.logo {{
    font-size: 34px;
    font-weight: bold;
    color: var(--green);
    text-shadow: 0 0 15px #16a34a;
    letter-spacing: 3px;
}}

.subtitle {{
    color: var(--muted);
    margin-top: 10px;
    line-height: 1.8;
    font-size: 12px;
}}

.terminal-status {{
    color: var(--green);
    margin-top: 20px;
    font-size: 13px;
    line-height: 1.8;
}}

.scan-date {{
    color: var(--muted);
    font-size: 12px;
}}

.section {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 24px;
    margin-bottom: 24px;
    box-shadow: 0 0 15px rgba(22, 163, 74, 0.07);
}}

h2 {{
    color: var(--green);
    font-size: 16px;
    letter-spacing: 1px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 14px;
    margin-top: 0;
}}

.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 15px;
}}

.metric {{
    background: #0d1b12;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
}}

.metric-label {{
    font-size: 11px;
    color: var(--muted);
}}

.metric-value {{
    font-size: 32px;
    color: var(--green);
    margin-top: 13px;
    font-weight: bold;
}}

.score-status {{
    margin-top: 12px;
    font-size: 12px;
}}

.score-track {{
    height: 12px;
    background: #183322;
    border-radius: 20px;
    overflow: hidden;
    margin-top: 18px;
}}

.score-fill {{
    height: 100%;
    width: {score}%;
    background: var(--green);
    border-radius: 20px;
}}

.high {{ color: var(--red); }}
.review {{ color: var(--yellow); }}
.low {{ color: var(--green); }}
.info {{ color: var(--blue); }}

.danger {{ color: var(--red); }}
.safe {{ color: var(--green); }}
.warning {{ color: var(--yellow); }}

.chart-layout {{
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 35px;
    padding: 20px 0;
}}

canvas {{
    max-width: 100%;
    width: 300px;
    height: 300px;
}}

.legend {{
    display: grid;
    gap: 15px;
    min-width: 180px;
}}

.legend-item {{
    display: flex;
    justify-content: space-between;
    gap: 25px;
    font-size: 13px;
}}

.legend-label {{
    display: flex;
    align-items: center;
    gap: 9px;
}}

.dot {{
    width: 10px;
    height: 10px;
    border-radius: 50%;
    display: inline-block;
}}

table {{
    width: 100%;
    border-collapse: collapse;
}}

th, td {{
    padding: 14px 12px;
    border-bottom: 1px solid #163923;
    text-align: left;
    font-size: 12px;
}}

th {{
    color: var(--green);
    white-space: nowrap;
}}

td {{
    color: var(--light-green);
}}

.risk {{
    font-weight: bold;
}}

.firewall-box {{
    background: #101b13;
    border: 1px solid var(--border);
    padding: 20px;
    border-radius: 7px;
    font-size: 17px;
}}

.table-wrapper {{
    overflow-x: auto;
}}

footer {{
    text-align: center;
    color: var(--muted);
    font-size: 11px;
    line-height: 2;
    padding: 25px;
}}

@media(max-width: 650px) {{

    body {{
        padding: 12px;
    }}

    .section {{
        padding: 16px;
    }}

    .logo {{
        font-size: 26px;
    }}

}}

</style>

</head>

<body>

<div class="container">

<header>

<div class="logo">[ MACSHIELD ]</div>

<div class="subtitle">
LOCAL SECURITY ASSESSMENT TOOL
<br>
YEREL SİBER GÜVENLİK ANALİZ ARACI
</div>

<div class="terminal-status">
● SYSTEM SCAN COMPLETED
<br>
● SİSTEM TARAMASI TAMAMLANDI
</div>

<p class="scan-date">
SCAN DATE / TARAMA TARİHİ:
{html.escape(scan_date)}
</p>

</header>

<!-- SECURITY OVERVIEW -->

<div class="section">

<h2>SECURITY OVERVIEW / GÜVENLİK ÖZETİ</h2>

<div class="cards">

<div class="metric">
<div class="metric-label">OPEN PORTS / AÇIK PORTLAR</div>
<div class="metric-value">{len(port_findings)}</div>
</div>

<div class="metric">
<div class="metric-label">HIGH RISK / YÜKSEK RİSK</div>
<div class="metric-value high">{high_count}</div>
</div>

<div class="metric">
<div class="metric-label">REVIEW / İNCELEME</div>
<div class="metric-value review">{review_count}</div>
</div>

<div class="metric">
<div class="metric-label">LOW RISK / DÜŞÜK RİSK</div>
<div class="metric-value low">{low_count}</div>
</div>

</div>
</div>

<!-- SECURITY SCORE -->

<div class="section">

<h2>SECURITY SCORE / GÜVENLİK PUANI</h2>

<div class="metric">

<div class="metric-label">
MACSHIELD SECURITY SCORE / GÜVENLİK PUANI
</div>

<div class="metric-value {score_color}">
{score}/100
</div>

<div class="score-status {score_color}">
{score_label}
</div>

<div class="score-track">
<div class="score-fill"></div>
</div>

</div>

<br>

<h2>SCORE DEDUCTIONS / PUAN KESİNTİLERİ</h2>

<div class="table-wrapper">

<table>

<tr>
<th>REASON / NEDEN</th>
<th>POINTS / PUAN</th>
</tr>

{deduction_rows}

</table>

</div>

</div>

<!-- RISK CHART -->

<div class="section">

<h2>RISK DISTRIBUTION / RİSK DAĞILIMI</h2>

<div class="chart-layout">

<canvas id="riskChart" width="300" height="300"></canvas>

<div class="legend" id="chartLegend"></div>

</div>

</div>

<!-- SYSTEM INFORMATION -->

<div class="section">

<h2>SYSTEM INFORMATION / SİSTEM BİLGİLERİ</h2>

<div class="table-wrapper">

<table>

{system_rows}

</table>

</div>

</div>

<!-- PORT ANALYSIS -->

<div class="section">

<h2>PORT ANALYSIS / PORT ANALİZİ</h2>

<div class="table-wrapper">

<table>

<tr>
<th>PORT</th>
<th>SERVICE / HİZMET</th>
<th>PROCESS / SÜREÇ</th>
<th>RISK / RİSK</th>
<th>ANALYSIS / ANALİZ</th>
</tr>

{rows}

</table>

</div>

</div>

<!-- FIREWALL -->

<div class="section">

<h2>FIREWALL STATUS / GÜVENLİK DUVARI</h2>

<div class="firewall-box {firewall_class}">
● {firewall_tr} / {firewall_en}
</div>

</div>

<footer>

MACSHIELD SECURITY PROJECT
<br>
PYTHON BASED LOCAL SECURITY ANALYSIS
<br>
YEREL SİBER GÜVENLİK ANALİZ PROJESİ
<br>
NOT A CERTIFIED SECURITY AUDIT
<br>
RESMÎ BİR GÜVENLİK DENETİMİ DEĞİLDİR

</footer>

</div>

<script>

const riskData = {chart_data};

const labels = ["HIGH", "REVIEW", "LOW", "INFO"];

const colors = [
    "#ff5252",
    "#facc15",
    "#39ff88",
    "#60a5fa"
];

const canvas = document.getElementById("riskChart");
const ctx = canvas.getContext("2d");

const values = labels.map(label => riskData[label]);

const total = values.reduce((sum, value) => sum + value, 0);

const centerX = 150;
const centerY = 150;
const radius = 105;
const innerRadius = 65;

let startAngle = -Math.PI / 2;

if (total > 0) {{

    values.forEach((value, index) => {{

        if (value === 0) return;

        const slice = (value / total) * Math.PI * 2;

        ctx.beginPath();

        ctx.arc(
            centerX,
            centerY,
            radius,
            startAngle,
            startAngle + slice
        );

        ctx.arc(
            centerX,
            centerY,
            innerRadius,
            startAngle + slice,
            startAngle,
            true
        );

        ctx.closePath();

        ctx.fillStyle = colors[index];
        ctx.fill();

        startAngle += slice;

    }});

}} else {{

    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, 0, Math.PI * 2);
    ctx.arc(centerX, centerY, innerRadius, 0, Math.PI * 2, true);
    ctx.fillStyle = "#163923";
    ctx.fill();

}}

ctx.fillStyle = "#39ff88";
ctx.font = "bold 25px monospace";
ctx.textAlign = "center";
ctx.textBaseline = "middle";
ctx.fillText(total, centerX, centerY);

const legend = document.getElementById("chartLegend");

const translations = {{
    HIGH: "Yüksek Risk",
    REVIEW: "İnceleme",
    LOW: "Düşük Risk",
    INFO: "Bilgi"
}};

labels.forEach((label, index) => {{

    const item = document.createElement("div");
    item.className = "legend-item";

    const name = document.createElement("span");
    name.className = "legend-label";

    const dot = document.createElement("span");
    dot.className = "dot";
    dot.style.backgroundColor = colors[index];

    name.appendChild(dot);

    name.appendChild(
        document.createTextNode(
            label + " / " + translations[label]
        )
    );

    const count = document.createElement("strong");
    count.textContent = values[index];

    item.appendChild(name);
    item.appendChild(count);

    legend.appendChild(item);

}});

</script>

</body>
</html>
"""

    # ==========================================
    # SAVE HTML
    # ==========================================

    html_file = f"reports/macshield_{timestamp}.html"

    with open(html_file, "w", encoding="utf-8") as file:
        file.write(html_content)

    print("\n[REPORTS GENERATED]")
    print("JSON:", json_file)
    print("HTML:", html_file)

    return json_file


if __name__ == "__main__":
    print("MacShield Report Generator")
    print("Run: python src/main.py")

