<div align="center"><img src="assets/webguard-logo.png" alt="WEBGUARD Logo" width="320">WEBGUARD

Know before you click.

An open-source domain intelligence platform powered by OSINT.

Explore DNS records, investigate public domain registration data, and discover publicly logged certificates — all from one interface.

""Live Demo" (https://img.shields.io/badge/Live%20Demo-WEBGUARD-00e676?style=for-the-badge)" (https://justincheriyantiju-glitch.github.io/WEBGUARD/)
""GitHub" (https://img.shields.io/badge/GitHub-Repository-white?style=for-the-badge&logo=github)" (https://github.com/justincheriyantiju-glitch/WEBGUARD)

</div>---

Overview

WEBGUARD is a lightweight, open-source OSINT (Open-Source Intelligence) domain research platform.

It brings together publicly available domain information to help users understand a domain's DNS configuration, registration metadata, and certificate history.

WEBGUARD focuses on collecting and presenting public information — not making security or trustworthiness judgments.

Features

🌐 DNS Intelligence

Retrieve publicly available DNS records, including:

- A — IPv4 addresses
- AAAA — IPv6 addresses
- CNAME — Canonical names
- MX — Mail exchange records
- NS — Nameservers
- TXT — Text records

📋 RDAP Lookup

Explore publicly available domain registration information through Registration Data Access Protocol (RDAP).

Information may include:

- Registrar and registration details
- Domain status codes
- Nameservers
- Registration and expiration events
- Available entity information

📜 Certificate Transparency

Explore publicly logged TLS certificate information.

Discover information such as:

- Certificate entries
- Certificate issuers
- Validity periods
- Listed domain names and subdomains

Certificate Transparency records are historical public records. Their presence does not prove that a domain or subdomain is currently active.

---

Architecture

WEBGUARD uses a multi-backend architecture designed to provide an alternative API endpoint when the primary backend is unavailable.

Priority| Provider| Role
1| Deplexo| Primary backend
2| Hostless| Secondary backend
3| —| No tertiary backend configured

The frontend is hosted through GitHub Pages.

Backend failover

The frontend is designed to try the primary backend first and fall back to the secondary backend when eligible request failures occur.

Each new analysis starts with the primary backend.

---

Technology Stack

Component| Technology
Frontend| HTML, CSS, JavaScript
Backend| Node.js
API Framework| Express
DNS Resolution| Node.js DNS
Domain Parsing| tldts
Registration Data| RDAP
Certificate Data| Certificate Transparency
Hosting| GitHub Pages, Deplexo, Hostless

---

Project Structure

WEBGUARD/
│
├── index.html
├── webguard-api-inspector.html
├── README.md
│
└── backend/
    ├── Dockerfile
    ├── package.json
    │
    └── src/
        └── server.js

---

Getting Started

Requirements

- Node.js 20 or later
- npm

1. Clone the repository

git clone https://github.com/justincheriyantiju-glitch/WEBGUARD.git

2. Enter the project directory

cd WEBGUARD/backend

3. Install dependencies

npm install

4. Start the backend

npm start

The backend runs on the configured port, defaulting to "3000".

---

API Endpoints

Endpoint| Description
"/"| API information
"/api/health"| Backend health status
"/api/status"| Platform and module status
"/api/analyze"| Domain OSINT analysis

Example request

POST /api/analyze
Content-Type: application/json

{
  "target": "example.com"
}

The API returns available DNS, RDAP, and Certificate Transparency information.

---

Privacy & Scope

WEBGUARD is designed around publicly accessible domain intelligence.

- No API keys are required.
- No API keys are embedded in the frontend.
- No user accounts are required by the current application.
- No security scoring or trust verdicts are generated.
- No phishing or malware detection is performed.
- No target website content is fetched.
- No target-site redirect inspection is performed.

Important limitations

WEBGUARD is an OSINT research tool, not a security scanner.

Public records may be incomplete, outdated, unavailable, or inconsistent. DNS records can change, RDAP availability varies by domain registry, and Certificate Transparency records may describe certificates that are no longer valid.

Missing information does not mean a domain is safe or malicious.

---

Contributing

Contributions, suggestions, and improvements are welcome.

1. Fork the repository.
2. Create a new branch.
3. Make your changes.
4. Test your changes.
5. Submit a pull request.

Please keep contributions aligned with WEBGUARD's OSINT-only scope.

---

License

This project is open source. See the repository's license file for applicable terms.

---

<div align="center">WEBGUARD

Know before you click.

Built with curiosity, code, and open-source intelligence.

</div>
