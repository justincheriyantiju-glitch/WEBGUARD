<div align="center">

<img src="assets/webguard-logo.png" alt="WEBGUARD logo" width="280">

# WEBGUARD

**Know before you click.**

An open-source domain intelligence platform powered by OSINT.
Explore DNS records, investigate public registration data, and discover publicly logged certificates, all from one interface.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-WEBGUARD-00e676?style=for-the-badge)](https://justincheriyantiju-glitch.github.io/WEBGUARD/)
[![GitHub](https://img.shields.io/badge/GitHub-Repository-white?style=for-the-badge&logo=github)](https://github.com/justincheriyantiju-glitch/WEBGUARD)

![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-5-000000?logo=express&logoColor=white)
![Frontend](https://img.shields.io/badge/Frontend-GitHub%20Pages-181717?logo=github&logoColor=white)
![Scope](https://img.shields.io/badge/Scope-OSINT%20only-72e6aa)

</div>

---

## Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Getting started](#getting-started)
- [API reference](#api-reference)
- [Privacy and scope](#privacy-and-scope)
- [Contributing](#contributing)
- [License](#license)
- [Contact](#contact)

---

## Overview

WEBGUARD is a lightweight OSINT (Open-Source Intelligence) research tool. It gathers publicly available domain information so you can understand a domain's DNS configuration, registration metadata and certificate history.

It **collects and presents public information**. It does not make security or trustworthiness judgments.

---

## Features

| | Module | What you get |
|---|---|---|
| 🌐 | **DNS intelligence** | `A`, `AAAA`, `CNAME`, `MX`, `NS` and `TXT` records |
| 📋 | **RDAP lookup** | Registrar details, status codes, nameservers, registration and expiry events, available entities |
| 📜 | **Certificate Transparency** | Logged certificates, issuers, validity periods, listed domains and subdomains |

> [!NOTE]
> Certificate Transparency records are historical. A certificate listing does not prove that a domain or subdomain is currently active.

---

## Architecture

WEBGUARD uses a multi-backend setup so there is an alternative API endpoint when the primary one is unavailable.

| Priority | Provider | Role |
|:---:|---|---|
| 1 | Deplexo | Primary backend |
| 2 | Hostless | Secondary backend |
| 3 | n/a | No tertiary backend configured |

```mermaid
flowchart LR
    U[Browser<br/>GitHub Pages] --> P{Primary<br/>Deplexo}
    P -- OK --> R[Result]
    P -- Eligible failure --> S{Secondary<br/>Hostless}
    S -- OK --> R
    S -- Failure --> E[Error shown]
```

**Failover behaviour**

- Every new analysis starts with the primary backend.
- The frontend falls back to the secondary only on eligible request failures, such as network errors, timeouts or server errors.

---

## Tech stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Node.js, Express |
| DNS resolution | Node.js `dns` |
| Domain parsing | `tldts` |
| Registration data | RDAP |
| Certificate data | Certificate Transparency (crt.sh) |
| Hosting | GitHub Pages, Deplexo, Hostless |

---

## Project structure

```text
WEBGUARD/
├── index.html
├── webguard-api-inspector.html
├── README.md
├── assets/
│   └── webguard-logo.png
└── backend/
    ├── Dockerfile
    ├── package.json
    └── src/
        └── server.js
```

---

## Getting started

**Requirements:** Node.js 20 or later, and npm.

```bash
# 1. Clone the repository
git clone https://github.com/justincheriyantiju-glitch/WEBGUARD.git

# 2. Enter the backend directory
cd WEBGUARD/backend

# 3. Install dependencies
npm install

# 4. Start the backend
npm start
```

The backend listens on `PORT`, defaulting to `3000`.

To use the frontend against a local backend, open `index.html` and point `API_BASE` at `http://localhost:3000`. Your local origin must also be allowed by the backend's CORS list.

---

## API reference

| Method | Endpoint | Description |
|:---:|---|---|
| `GET` | `/` | API information |
| `GET` | `/api/health` | Backend health status |
| `GET` | `/api/status` | Platform and module status |
| `POST` | `/api/analyze` | Domain OSINT analysis |

### Example

```http
POST /api/analyze
Content-Type: application/json

{
  "url": "https://example.com"
}
```

The response contains the available DNS, RDAP and Certificate Transparency data for the target.

---

## Privacy and scope

WEBGUARD is built around publicly accessible domain intelligence.

- ✅ No API keys required
- ✅ No API keys embedded in the frontend
- ✅ No user accounts
- ✅ No target website content fetched
- ❌ No security scoring or trust verdicts
- ❌ No phishing or malware detection
- ❌ No target-site redirect inspection

> [!IMPORTANT]
> WEBGUARD is an OSINT research tool, **not a security scanner**.
> Public records can be incomplete, outdated, unavailable or inconsistent. DNS records change, RDAP availability varies by registry, and Certificate Transparency may list certificates that are no longer valid.
> **Missing information does not mean a domain is safe or malicious.**

---

## Contributing

Contributions, suggestions and improvements are welcome.

1. Fork the repository
2. Create a new branch
3. Make your changes
4. Test them
5. Open a pull request

Please keep contributions within WEBGUARD's OSINT-only scope.

---

## License

No License — All Rights Reserved.

Copyright © 2026 WEBGUARD. All rights reserved.

---

## Contact

Questions, feedback or security reports?

<div align="center">

[![Contact WEBGUARD](https://img.shields.io/badge/Contact%20Us-Send%20an%20Email-0078D4?style=for-the-badge&logo=microsoftoutlook&logoColor=white)](mailto:webguardhq@outlook.com)

</div>

---

<div align="center">

**WEBGUARD**
*Know before you click.*

Built with curiosity, code and open-source intelligence.

</div>
