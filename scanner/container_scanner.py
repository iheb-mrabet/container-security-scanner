import json
import subprocess


def run_command(command):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )
    return result.stdout


def add_finding(findings, severity, title, description, recommendation):
    findings.append({
        "severity": severity,
        "title": title,
        "description": description,
        "recommendation": recommendation
    })


def inspect_container(container_name):
    output = run_command(["docker", "inspect", container_name])
    return json.loads(output)[0]


def scan_container(container_name):
    findings = []
    data = inspect_container(container_name)

    config = data.get("Config", {})
    host_config = data.get("HostConfig", {})

    user = config.get("User", "")
    privileged = host_config.get("Privileged", False)
    network_mode = host_config.get("NetworkMode", "")
    binds = host_config.get("Binds") or []

    if user == "" or user == "root" or user == "0":
        add_finding(
            findings,
            "HIGH",
            "Container runs as root",
            "The running container uses root or has no non-root user defined.",
            "Run the container with --user or define USER in the Dockerfile."
        )

    if privileged:
        add_finding(
            findings,
            "HIGH",
            "Privileged container detected",
            "Privileged containers have extended host access and weaken isolation.",
            "Avoid --privileged unless absolutely required."
        )

    if network_mode == "host":
        add_finding(
            findings,
            "MEDIUM",
            "Host network mode enabled",
            "Host networking removes network isolation between container and host.",
            "Use bridge networking unless host mode is strictly required."
        )

    for bind in binds:
        if bind.startswith("/var/run/docker.sock"):
            add_finding(
                findings,
                "HIGH",
                "Docker socket mounted",
                "Mounting docker.sock can allow container-to-host control.",
                "Do not mount /var/run/docker.sock unless strictly necessary."
            )

    return findings
