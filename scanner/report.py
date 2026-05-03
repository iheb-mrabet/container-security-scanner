import json
from datetime import datetime
from html import escape


SEVERITY_SCORES = {
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2
}


def calculate_score(findings):
    if not findings:
        return 100

    penalty = sum(SEVERITY_SCORES.get(f["severity"], 0) for f in findings)
    return max(0, 100 - penalty)


def severity_summary(findings):
    return {
        "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
        "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "LOW": sum(1 for f in findings if f["severity"] == "LOW")
    }


def build_report(target, findings):
    return {
        "target": target,
        "scan_time": datetime.utcnow().isoformat() + "Z",
        "risk_score": calculate_score(findings),
        "total_findings": len(findings),
        "severity_summary": severity_summary(findings),
        "findings": findings
    }


def save_json_report(report, output_path):
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)


def save_html_report(report, output_path):
    findings_html = ""

    if report["findings"]:
        for finding in report["findings"]:
            findings_html += f"""
            <div class="finding">
                <h3>{escape(finding["severity"])} - {escape(finding["title"])}</h3>
                <p><strong>Description:</strong> {escape(finding["description"])}</p>
                <p><strong>Recommendation:</strong> {escape(finding["recommendation"])}</p>
            </div>
            """
    else:
        findings_html = "<p class='safe'>No issues found.</p>"

    html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Container Security Scanner Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 40px;
            background: #f4f6f8;
            color: #222;
        }}
        .card {{
            background: white;
            padding: 25px;
            border-radius: 12px;
            margin-bottom: 20px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }}
        h1 {{
            color: #111;
        }}
        .score {{
            font-size: 32px;
            font-weight: bold;
        }}
        .finding {{
            background: #fff;
            border-left: 6px solid #d9534f;
            padding: 15px;
            margin-bottom: 15px;
            border-radius: 8px;
        }}
        .safe {{
            color: green;
            font-weight: bold;
        }}
        table {{
            border-collapse: collapse;
            width: 100%;
        }}
        td, th {{
            border: 1px solid #ddd;
            padding: 10px;
        }}
    </style>
</head>
<body>
    <div class="card">
        <h1>Container Security Scanner Report</h1>
        <p><strong>Target:</strong> {escape(report["target"])}</p>
        <p><strong>Scan time:</strong> {escape(report["scan_time"])}</p>
        <p class="score">Risk Score: {report["risk_score"]}/100</p>
    </div>

    <div class="card">
        <h2>Severity Summary</h2>
        <table>
            <tr>
                <th>High</th>
                <th>Medium</th>
                <th>Low</th>
                <th>Total</th>
            </tr>
            <tr>
                <td>{report["severity_summary"]["HIGH"]}</td>
                <td>{report["severity_summary"]["MEDIUM"]}</td>
                <td>{report["severity_summary"]["LOW"]}</td>
                <td>{report["total_findings"]}</td>
            </tr>
        </table>
    </div>

    <div class="card">
        <h2>Findings</h2>
        {findings_html}
    </div>
</body>
</html>
"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
