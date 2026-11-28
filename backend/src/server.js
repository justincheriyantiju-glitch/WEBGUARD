"use strict";

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

const dns = require("node:dns").promises;
const net = require("node:net");
const { getDomain } = require("tldts");

const app = express();

const PORT = Number(process.env.PORT || 3000);
const VERSION = "3.0.0";

const FRONTEND_ORIGIN =
    process.env.FRONTEND_ORIGIN ||
    "https://justincheriyantiju-glitch.github.io";

const MAX_BYTES = 1024 * 1024;

app.disable("x-powered-by");

app.use(helmet());

app.use(cors({
    origin(origin, callback) {
        if (!origin || origin === FRONTEND_ORIGIN) {
            return callback(null, true);
        }

        callback(new Error("Origin not allowed"));
    },
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type"]
}));

app.use(express.json({
    limit: "10kb",
    strict: true
}));

app.use("/api/", rateLimit({
    windowMs: 60000,
    limit: Number(process.env.RATE_LIMIT_PER_MINUTE || 20),
    standardHeaders: "draft-8",
    legacyHeaders: false
}));

// ----------------------------------
// HTTP HELPERS
// ----------------------------------

function createTimeout(ms) {
    const controller = new AbortController();

    const timer = setTimeout(
        () => controller.abort(),
        ms
    );

    return {
        signal: controller.signal,
        clear: () => clearTimeout(timer)
    };
}

async function fetchJson(url, timeoutMs = 12000) {
    const timeout = createTimeout(timeoutMs);

    try {
        const response = await fetch(url, {
            headers: {
                Accept: "application/json",
                "User-Agent": "WEBGUARD-OSINT/3.0"
            },
            signal: timeout.signal,
            redirect: "error"
        });

        if (!response.ok) {
            throw new Error(`Upstream HTTP ${response.status}`);
        }

        const length = Number(
            response.headers.get("content-length")
        );

        if (Number.isFinite(length) && length > MAX_BYTES) {
            throw new Error("Upstream response too large");
        }

        const reader = response.body?.getReader();

        if (!reader) return {};

        const chunks = [];
        let total = 0;

        while (true) {
            const { done, value } = await reader.read();

            if (done) break;

            total += value.byteLength;

            if (total > MAX_BYTES) {
                await reader.cancel().catch(() => {});
                throw new Error("Upstream response exceeded size limit");
            }

            chunks.push(Buffer.from(value));
        }

        const text = Buffer.concat(chunks).toString("utf8");

        return text ? JSON.parse(text) : {};

    } finally {
        timeout.clear();
    }
}

function timed(promise, ms, label) {
    let timer;

    return Promise.race([
        promise,
        new Promise((_, reject) => {
            timer = setTimeout(
                () => reject(new Error(`${label} timed out`)),
                ms
            );
        })
    ]).finally(() => clearTimeout(timer));
}

// ----------------------------------
// DOMAIN PARSING
// ----------------------------------

function parseTarget(input) {
    if (
        typeof input !== "string" ||
        !input.trim() ||
        input.length > 2048
    ) {
        throw new Error(
            "Enter a domain or URL (maximum 2048 characters)."
        );
    }

    let raw = input.trim();

    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
        raw = "https://" + raw;
    }

    let parsed;

    try {
        parsed = new URL(raw);
    } catch {
        throw new Error("Enter a valid domain or URL.");
    }

    if (!["http:", "https:"].includes(parsed.protocol)) {
        throw new Error("Only HTTP and HTTPS URL formats are accepted.");
    }

    if (parsed.username || parsed.password) {
        throw new Error("URLs with embedded credentials are not accepted.");
    }

    if (parsed.port && !["80", "443"].includes(parsed.port)) {
        throw new Error("Only standard web ports are accepted.");
    }

    const hostname = parsed.hostname
        .toLowerCase()
        .replace(/\.$/, "");

    if (
        !hostname ||
        hostname === "localhost" ||
        hostname.endsWith(".localhost") ||
        hostname.endsWith(".local") ||
        hostname.endsWith(".internal") ||
        net.isIP(hostname)
    ) {
        throw new Error(
            "Enter a public domain name, not a local hostname or IP address."
        );
    }

    const validHostname =
        /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/i;

    if (!validHostname.test(hostname)) {
        throw new Error("The domain contains invalid characters.");
    }

    const domain = getDomain(hostname);

    if (!domain) {
        throw new Error(
            "Could not determine the registrable public domain."
        );
    }

    parsed.hash = "";

    return {
        input: input.trim(),
        url: parsed.toString(),
        hostname,
        domain
    };
}

// ----------------------------------
// DNS INTELLIGENCE
// ----------------------------------

async function dnsInfo(hostname) {
    const types = [
        "A",
        "AAAA",
        "CNAME",
        "MX",
        "NS",
        "TXT"
    ];

    const results = await Promise.all(
        types.map(async type => {
            try {
                const records = await timed(
                    dns.resolve(hostname, type),
                    5000,
                    `${type} lookup`
                );

                return [type, records, null];

            } catch (error) {
                const absent = [
                    "ENODATA",
                    "ENOTFOUND",
                    "ENODOMAIN"
                ].includes(error.code);

                return [
                    type,
                    [],
                    absent
                        ? "No record found for this type."
                        : error.message
                ];
            }
        })
    );

    const records = {};
    const notes = {};

    for (const [type, value, note] of results) {
        records[type] = value;

        if (note) {
            notes[type] = note;
        }
    }

    let addresses = [
        ...(records.A || []),
        ...(records.AAAA || [])
    ];

    if (!addresses.length) {
        for (const cname of (records.CNAME || []).slice(0, 3)) {
            try {
                const found = await timed(
                    dns.lookup(cname, { all: true }),
                    4000,
                    "CNAME lookup"
                );

                addresses.push(
                    ...found.map(item => item.address)
                );

            } catch {}
        }
    }

    return {
        records,
        notes,
        addresses: [...new Set(addresses)]
    };
}

// ----------------------------------
// RDAP INTELLIGENCE
// ----------------------------------

async function rdapLookup(domain) {
    try {
        const bootstrap = await fetchJson(
            "https://data.iana.org/rdap/dns.json",
            9000
        );

        const service = (bootstrap.services || []).find(
            ([tlds]) =>
                (tlds || []).some(
                    tld =>
                        domain === tld ||
                        domain.endsWith("." + tld)
                )
        );

        if (!service) {
            return {
                status: "unavailable",
                note: "No RDAP endpoint found for this suffix."
            };
        }

        const base =
            (service[1] || []).find(
                url => url.startsWith("https://")
            ) || service[1]?.[0];

        if (!base) {
            return {
                status: "unavailable",
                note: "No RDAP base URL published."
            };
        }

        const data = await fetchJson(
            base.replace(/\/$/, "") +
            "/domain/" +
            encodeURIComponent(domain)
        );

        return {
            status: "success",
            source: base,
            ldh_name: data.ldhName || domain,
            handle: data.handle || null,
            status_codes: data.status || [],

            events: (data.events || []).map(event => ({
                action: event.eventAction,
                date: event.eventDate
            })),

            nameservers: (data.nameservers || [])
                .map(ns => ns.ldhName)
                .filter(Boolean),

            entities: (data.entities || []).map(entity => ({
                roles: entity.roles || [],
                handle: entity.handle || null
            })),

            secure_dns: data.secureDNS || null
        };

    } catch (error) {
        return {
            status: "unavailable",
            note: error.message
        };
    }
}

// ----------------------------------
// CERTIFICATE TRANSPARENCY
// ----------------------------------

async function certificateTransparency(domain) {
    try {
        const query = encodeURIComponent("%." + domain);

        const rows = await fetchJson(
            `https://crt.sh/?q=${query}&output=json`,
            15000
        );

        const seen = new Set();
        const discovered = new Set();
        const certificates = [];

        for (const row of (Array.isArray(rows) ? rows : [])) {
            const names = String(row.name_value || "")
                .split(/\r?\n/)
                .map(name => name.trim().toLowerCase())
                .filter(Boolean);

            const validNames = names.filter(name => {
                const normalized = name.startsWith("*.")
                    ? name.slice(2)
                    : name;

                return (
                    normalized === domain ||
                    normalized.endsWith("." + domain)
                );
            });

            validNames.forEach(name => discovered.add(name));

            const id = String(
                row.id ||
                `${row.common_name}|${row.not_before}|${row.not_after}`
            );

            if (seen.has(id)) continue;

            seen.add(id);

            certificates.push({
                id: row.id || null,
                common_name: row.common_name || null,
                issuer: row.issuer_name || null,
                not_before: row.not_before || null,
                not_after: row.not_after || null,
                dns_names: validNames
            });

            if (certificates.length >= 100) break;
        }

        return {
            status: "success",
            source: "crt.sh",
            certificate_count: Array.isArray(rows) ? rows.length : 0,
            returned_certificate_count: certificates.length,
            discovered_domain_count: discovered.size,
            discovered_domains: [...discovered].slice(0, 200),
            certificates
        };

    } catch (error) {
        return {
            status: "unavailable",
            source: "crt.sh",
            note: error.message
        };
    }
}

// ----------------------------------
// API ROUTES
// ----------------------------------

app.get("/", (_req, res) => {
    res.json({
        platform: "WEBGUARD",
        purpose: "Public-domain OSINT",
        version: VERSION,
        endpoints: [
            "/api/health",
            "/api/status",
            "/api/analyze"
        ]
    });
});

app.get("/api/health", (_req, res) => {
    res.json({
        status: "healthy",
        service: "webguard-api",
        version: VERSION
    });
});

app.get("/api/status", (_req, res) => {
    res.json({
        platform: "WEBGUARD",
        version: VERSION,
        mode: "OSINT_ONLY",
        backend: "operational",

        modules: {
            domain_parsing: "operational",
            dns_intelligence: "operational",
            rdap_registration_data: "operational",
            certificate_transparency: "operational",

            threat_detection: "not_included",
            security_scoring: "not_included",
            website_fetching: "not_included",
            redirect_inspection: "not_included",

            api_keys_required: false
        }
    });
});

app.post("/api/analyze", async (req, res, next) => {
    try {
        const target = parseTarget(
            req.body?.url || req.body?.domain
        );

        const started = Date.now();

        const [dnsData, rdapData, ctData] = await Promise.all([
            dnsInfo(target.hostname),
            rdapLookup(target.domain),
            certificateTransparency(target.domain)
        ]);

        res.json({
            platform: "WEBGUARD",
            version: VERSION,
            mode: "OSINT_ONLY",
            generated_at: new Date().toISOString(),
            duration_ms: Date.now() - started,

            target,

            dns: dnsData,
            rdap: rdapData,
            certificate_transparency: ctData,

            interpretation: {
                purpose:
                    "Publicly available domain registration, DNS and certificate transparency information.",

                limitations: [
                    "This is OSINT metadata, not a security verdict or reputation check.",
                    "Certificate Transparency entries do not prove a hostname is currently online or controlled by the same party.",
                    "DNS records can change and may differ by resolver or location.",
                    "Missing public data does not prove that a domain is suspicious or trustworthy."
                ]
            }
        });

    } catch (error) {
        next(error);
    }
});

// ----------------------------------
// ERROR HANDLING
// ----------------------------------

app.use((error, _req, res, _next) => {
    const message = error.message || "Unexpected server error.";

    const badRequest =
        /^(Enter |Only |URLs |The domain|Could not)/.test(message);

    const status =
        message === "Origin not allowed"
            ? 403
            : badRequest
                ? 400
                : 502;

    res.status(status).json({
        error: message
    });
});

// ----------------------------------
// START SERVER
// ----------------------------------

app.listen(PORT, "0.0.0.0", () => {
    console.log(
        `WEBGUARD OSINT API v${VERSION} listening on ${PORT}`
    );
});
