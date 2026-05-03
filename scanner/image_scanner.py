import json
import subprocess


def run_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout
    except subprocess.CalledProcessError as e:
        raise RuntimeError(e.stderr.strip())


def add_finding(findings, severity, title, description, recommendation):
    findings.append({
        "severity": severity,
        "title": title,
        "description": description,
        "recommendation": recommendation
    })


def inspect_image(image_name):
    output = run_command(["docker", "inspect", image_name])
    data = json.loads(output)
    return data[0]


def scan_image(image_name):
    findings = []
    image_data = inspect_image(image_name)

    config = image_data.get("Config", {})
    user = config.get("User", "")
    exposed_ports = config.get("ExposedPorts") or {}
    env_vars = config.get("Env") or {}

    if user == "" or user == "root" or user == "0":
        add_finding(
            findings,
            "HIGH",
            "Image runs as root",
            "The image does not define a safe non-root user.",
            "Add a non-root USER instruction in the Dockerfile."
        )

    for port in exposed_ports.keys():
        if port.startswith("22/"):
            add_finding(
                findings,
                "MEDIUM",
                "Image exposes SSH port",
                "The image exposes port 22, which is usually unnecessary for containers.",
                "Remove SSH exposure unless absolutely required."
            )

    for env in env_vars:
        lower_env = env.lower()
        if any(secret in lower_env for secret in ["password=", "secret=", "token=", "apikey=", "api_key="]):
            add_finding(
                findings,
                "HIGH",
                "Possible secret in environment variable",
                "The image contains environment variables that may expose sensitive data.",
                "Use Docker secrets or a secure secret manager instead of hardcoded environment variables."
            )

    return findings
