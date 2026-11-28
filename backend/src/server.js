"use strict";

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const { rateLimit } = require("express-rate-limit");

const dns = require("node:dns").promises;
const net = require("node:net");

const app = express();
const PORT = process.env.PORT || 3000;

// ======================================
// CONFIGURATION
// ======================================

app.disable("x-powered-by");

app.use(helmet());

app.use(express.json({
    limit: "10kb"
}));

const allowedOrigins = [
    "https://justincheriyantiju-glitch.github.io"
];

app.use(cors({
    origin: function(origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) {
            return callback(null, true);
        }

        return callback(new Error("Origin not allowed"));
    }
}));

const scanLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        error: "Too many requests. Please try again later."
    }
});

// ======================================
// HELPERS
// ======================================

function normalizeURL(input) {
    if (typeof input !== "string") {
        throw new Error("URL must be a string.");
    }

    if (input.length > 2048) {
        throw new Error("URL is too long.");
    }

    const value = input.trim();

    if (!value || /\s/.test(value)) {
        throw new Error("Invalid URL format.");
    }

    let parsed;

    try {
        parsed = new URL(value);
    } catch {
        throw new Error("Please enter a valid URL.");
    }

    if (!["http:", "https:"].includes(parsed.protocol)) {
        throw new Error("Only HTTP and HTTPS are supported.");
    }

    if (parsed.username || parsed.password) {
        throw new Error("URLs containing credentials are not supported.");
    }

    if (parsed.port && !["80", "443"].includes(parsed.port)) {
        throw new Error("Non-standard ports are not supported.");
    }

    const hostname = parsed.hostname
        .toLowerCase()
        .replace(/\.$/, "");

    if (
        !hostname ||
        hostname === "localhost" ||
        hostname.endsWith(".localhost") ||
        hostname.endsWith(".local") ||
        hostname.endsWith(".internal")
    ) {
        throw new Error("Local or internal hostnames are not supported.");
    }

    if (net.isIP(hostname)) {
        throw new Error("IP-address scanning is not supported yet.");
    }

    if (!hostname.includes(".")) {
        throw new Error("Please enter a public domain name.");
    }

    parsed.hash = "";

    return {
        url: parsed.toString(),
        hostname
    };
}

// ======================================
// DNS INTELLIGENCE
// ======================================

async function getDNSRecords(hostname) {
    const records = {};

    const queries = [
        ["A", () => dns.resolve4(hostname)],
        ["AAAA", () => dns.resolve6(hostname)],
        ["MX", () => dns.resolveMx(hostname)],
        ["NS", () => dns.resolveNs(hostname)],
        ["TXT", () => dns.resolveTxt(hostname)]
    ];

    await Promise.all(
        queries.map(async ([type, resolver]) => {
            try {
                const result = await resolver();

                records[type] = {
                    status: "success",
                    data: result
                };

            } catch (error) {
                records[type] = {
                    status: "unavailable",
                    data: [],
                    reason: error.code || "DNS_LOOKUP_FAILED"
                };
            }
        })
    );

    return records;
}

// ======================================
// PUBLIC IP CHECK
// ======================================

function isPrivateIPv4(address) {
    const parts = address.split(".").map(Number);

    if (parts.length !== 4 || parts.some(n => n < 0 || n > 255)) {
        return true;
    }

    const [a, b] = parts;

    return (
        a === 0 ||
        a === 10 ||
        a === 127 ||
        a >= 224 ||
        (a === 100 && b >= 64 && b <= 127) ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 192 && b === 0) ||
        (a === 198 && (b === 18 || b === 19))
    );
}

function isPrivateIPv6(address) {
    const value = address.toLowerCase();

    return (
        value === "::" ||
        value === "::1" ||
        value.startsWith("fc") ||
        value.startsWith("fd") ||
        value.startsWith("fe8") ||
        value.startsWith("fe9") ||
        value.startsWith("fea") ||
        value.startsWith("feb") ||
        value.startsWith("::ffff:")
    );
}

async function inspectHost(hostname) {
    try {
        const addresses = await dns.lookup(hostname, {
            all: true,
            verbatim: true
        });

        if (!addresses.length) {
            return {
                status: "unavailable",
                addresses: []
            };
        }

        const containsPrivateAddress = addresses.some(item => {
            if (item.family === 4) {
                return isPrivateIPv4(item.address);
            }

            if (item.family === 6) {
                return isPrivateIPv6(item.address);
            }

            return true;
        });

        if (containsPrivateAddress) {
            throw new Error("Non-public address detected.");
        }

        return {
            status: "success",
            addresses
        };

    } catch {
        return {
            status: "unavailable",
            addresses: []
        };
    }
}

// ======================================
// RDAP INTELLIGENCE
// ======================================

async function getRDAP(domain) {
    try {
        const response = await fetch(
            "https://rdap.org/domain/" + encodeURIComponent(domain),
            {
                headers: {
                    "Accept": "application/rdap+json"
                },
                signal: AbortSignal.timeout(7000)
            }
        );

        if (!response.ok) {
            return {
                status: "unavailable",
                reason: "RDAP_LOOKUP_FAILED"
            };
        }

        const data = await response.json();

        const events = Array.isArray(data.events)
            ? data.events.map(event => ({
                action: event.eventAction,
                date: event.eventDate
            }))
            : [];

        return {
            status: "success",
            domain: data.ldhName || domain,
            registrar: data.entities?.[0]?.handle || null,
            events
        };

    } catch {
        return {
            status: "unavailable",
            reason: "RDAP_SERVICE_UNAVAILABLE"
        };
    }
}

// ======================================
// RISK ASSESSMENT
// ======================================

function assessRisk() {
    return {
        score: null,
        level: "UNDETERMINED",
        explanation:
            "Threat intelligence providers are not connected yet. " +
            "No safety verdict can currently be generated."
    };
}

// ======================================
// ROUTES
// ======================================

app.get("/", (req, res) => {
    res.json({
        platform: "WEBGUARD",
        backend: "operational",
        version: "1.1.0",
        scanning: "partial"
    });
});

app.get("/api/health", (req, res) => {
    res.json({
        status: "healthy",
        service: "webguard-api"
    });
});

app.get("/api/status", (req, res) => {
    res.json({
        platform: "WEBGUARD",
        backend: "operational",
        modules: {
            url_validation: "operational",
            dns_intelligence: "operational",
            rdap_intelligence: "operational",
            threat_intelligence: "not_configured",
            redirect_analysis: "not_configured",
            risk_assessment: "partial"
        }
    });
});

// ======================================
// MAIN ANALYSIS API
// ======================================

app.post("/api/analyze", scanLimiter, async (req, res) => {

    try {
        const { url } = req.body || {};

        const target = normalizeURL(url);

        const host = await inspectHost(target.hostname);

        if (host.status !== "success") {
            return res.status(422).json({
                error: "The domain could not be verified as a public host.",
                domain: target.hostname
            });
        }

        const [dnsRecords, rdap] = await Promise.all([
            getDNSRecords(target.hostname),
            getRDAP(target.hostname)
        ]);

        const report = {
            platform: "WEBGUARD",

            scan: {
                timestamp: new Date().toISOString(),
                status: "completed"
            },

            target: {
                submitted_url: url,
                normalized_url: target.url,
                domain: target.hostname
            },

            infrastructure: {
                addresses: host.addresses,
                dns: dnsRecords
            },

            registration: rdap,

            threat_intelligence: {
                status: "not_configured",
                sources: []
            },

            risk_assessment: assessRisk(),

            disclaimer:
                "This report is not a guarantee of website safety."
        };

        return res.json(report);

    } catch (error) {
        return res.status(400).json({
            error: error.message || "Analysis failed."
        });
    }
});

// ======================================
// ERROR HANDLER
// ======================================

app.use((err, req, res, next) => {
    if (res.headersSent) {
        return next(err);
    }

    console.error("Request error:", err.message);

    res.status(500).json({
        error: "An internal server error occurred."
    });
});

// ======================================
// START SERVER
// ======================================

app.listen(PORT, "0.0.0.0", () => {
    console.log("WEBGUARD API running on port " + PORT);
});
