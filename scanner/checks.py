def read_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.readlines()


def add_finding(findings, severity, title, description, recommendation):
    findings.append({
        "severity": severity,
        "title": title,
        "description": description,
        "recommendation": recommendation
    })


def scan_dockerfile(path):
    lines = read_file(path)
    findings = []
    content = "".join(lines).lower()

    has_user = False
    has_workdir = False

    for line in lines:
        clean = line.strip().lower()

        if not clean or clean.startswith("#"):
            continue

        if clean.startswith("from"):
            image = clean.replace("from", "").strip()

            if ":latest" in image or ":" not in image:
                add_finding(
                    findings,
                    "HIGH",
                    "Base image is not pinned",
                    "The Dockerfile uses an unpinned or latest base image, which can make builds unpredictable.",
                    "Use a fixed image version such as ubuntu:22.04 or python:3.12-slim."
                )

        if clean.startswith("user"):
            has_user = True
            if clean == "user root":
                add_finding(
                    findings,
                    "HIGH",
                    "Container explicitly runs as root",
                    "Running as root increases the impact of a container compromise.",
                    "Create a non-root user and use USER appuser."
                )

        if clean.startswith("workdir"):
            has_workdir = True

        if clean.startswith("expose"):
            if "22" in clean:
                add_finding(
                    findings,
                    "MEDIUM",
                    "SSH port exposed",
                    "Containers usually should not expose SSH.",
                    "Remove EXPOSE 22 unless strictly required."
                )

        if "curl | sh" in clean or "wget | sh" in clean:
            add_finding(
                findings,
                "HIGH",
                "Remote script execution detected",
                "Downloading and executing scripts directly from the internet is dangerous.",
                "Download, verify checksum/signature, then execute only trusted scripts."
            )

        if "chmod 777" in clean:
            add_finding(
                findings,
                "HIGH",
                "Overly permissive file permissions",
                "chmod 777 gives read, write, and execute permissions to everyone.",
                "Use least privilege permissions such as 755 or 750."
            )

        if clean.startswith("add ") and "http" in clean:
            add_finding(
                findings,
                "MEDIUM",
                "Remote ADD instruction used",
                "Using ADD with remote URLs can introduce unverified external content.",
                "Use COPY for local files or download files explicitly with verification."
            )

    if not has_user:
        add_finding(
            findings,
            "HIGH",
            "No non-root USER defined",
            "If no USER is defined, the container often runs as root by default.",
            "Create and switch to a non-root user."
        )

    if not has_workdir:
        add_finding(
            findings,
            "LOW",
            "No WORKDIR defined",
            "Without WORKDIR, commands may run from unexpected directories.",
            "Define WORKDIR /app or another explicit application directory."
        )

    if "apt-get install" in content and "rm -rf /var/lib/apt/lists" not in content:
        add_finding(
            findings,
            "LOW",
            "APT cache not cleaned",
            "Leaving package manager cache increases image size.",
            "Add rm -rf /var/lib/apt/lists/* after apt-get install."
        )

    return findings
