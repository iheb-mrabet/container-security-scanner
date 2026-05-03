# Container Security Scanner

A lightweight DevSecOps tool that scans Dockerfiles, Docker images, and running containers for common security misconfigurations.

## Features

- Dockerfile security scanning
- Docker image inspection using `docker inspect`
- Running container security analysis
- Risk score from 0 to 100
- Severity summary: HIGH / MEDIUM / LOW
- JSON report generation
- HTML report generation

## Security Checks

### Dockerfile checks
- Unpinned or `latest` base images
- Root user usage
- Exposed SSH port
- Missing `WORKDIR`
- APT cache not cleaned
- Dangerous commands such as `curl | sh`
- Overly permissive permissions such as `chmod 777`

### Docker image checks
- Image runs as root
- SSH port exposed
- Possible secrets in environment variables

### Running container checks
- Root execution
- Privileged mode
- Host network mode
- Docker socket mount

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/container-security-scanner.git
cd container-security-scanner

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

Usage

Scan a Dockerfile:

python -m scanner.main scan examples/Dockerfile.bad --json reports/dockerfile-bad.json --html reports/dockerfile-bad.html

Scan a Docker image:

python -m scanner.main image bad-container-test --json reports/bad-image.json --html reports/bad-image.html

Scan a running container:

python -m scanner.main container jenkins-devsecops --json reports/jenkins.json --html reports/jenkins.html
Example Result
Target: examples/Dockerfile.bad
Risk Score: 71/100

HIGH: 2
MEDIUM: 1
LOW: 2
TOTAL: 5
Project Structure
container-security-scanner/
├── scanner/
│   ├── main.py
│   ├── checks.py
│   ├── image_scanner.py
│   ├── container_scanner.py
│   └── report.py
├── examples/
│   ├── Dockerfile.bad
│   └── Dockerfile.good
├── reports/
├── requirements.txt
└── README.md
Author

Iheb Mrabet
