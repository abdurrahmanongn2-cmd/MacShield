def calculate_security_score(port_findings, firewall_status):

    score = 100
    deductions = []

    risk_weights = {
        "HIGH": 25,
        "REVIEW": 10,
        "INFO": 2,
        "LOW": 0
    }

    # Açık portları değerlendir
    for finding in port_findings:

        risk = finding.get("risk", "INFO")
        deduction = risk_weights.get(risk, 0)

        if deduction > 0:
            score -= deduction

            deductions.append({
                "reason": f"Port {finding.get('port')} - {risk}",
                "points": deduction
            })

    # Güvenlik duvarını değerlendir
    if firewall_status == "DISABLED":

        score -= 15

        deductions.append({
            "reason": "macOS Firewall is disabled",
            "points": 15
        })

    # Puanı 0-100 arasında tut
    score = max(0, min(100, score))

    return {
        "score": score,
        "deductions": deductions
    }