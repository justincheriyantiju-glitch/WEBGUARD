"use strict";

// ======================================
// WEBGUARD API
// Version 2.1.0
// ======================================

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const { rateLimit } = require("express-rate-limit");

const dns = require("node:dns").promises;
const net = require("node:net");
const ipaddr = require("ipaddr.js");

// ======================================
// CONFIGURATION
// ======================================

const app = express();

const PORT = Number(process.env.PORT) || 3000;
const VERSION = "2.1.0";

const TIMEOUT = 8000;
const CT_TIMEOUT = 15000;
const MAX_RESPONSE_SIZE = 1024 * 1024;

const GOOGLE_API_KEY = process.env.GOOGLE_SAFE_BROWSING_KEY;
const URLHAUS_AUTH_KEY = process.env.URLHAUS_AUTH_KEY;

const ALLOWED_ORIGINS = [
    "https://justincheriyantiju-glitch.github.io"
];

// ======================================
// SECURITY
// ======================================

app.disable("x-powered-by");

app.use(helmet());

app.use(express.json({
    limit: "10kb",
    strict: true
}));

app.use(cors({
    origin(origin, callback) {
        if (!origin || ALLOWED_ORIGINS.includes(origin)) {
            return callback(null, true);
        }

        return callback(new Error("Origin not allowed"));
    },
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type"]
}));

const scanLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        error: "Too many requests. Try again later."
    }
});

// ======================================
// SHARED HELPERS
// ======================================

function result(status, data = null, reason = null) {
    return {
        status,
        data,
        ...(reason ? { reason } : {})
    };
}

function errorReason(error, fallback) {
    if (error.name === "AbortError") {
        return "REQUEST_TIMEOUT";
    }

    return fallback;
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// Fetch with a timeout that covers BOTH headers and body.

async function safeFetch(url, options = {}, timeoutMs = TIMEOUT) {
    const controller = new AbortController();

    const timeout = setTimeout(() => {
        controller.abort();
    }, timeoutMs);

    try {
        const response = await fetch(url, {
            ...options,
            signal: controller.signal,
            redirect: "error"
        });

        const contentLength = Number(
            response.headers.get("content-length")
        );

        if (
            Number.isFinite(contentLength) &&
            contentLength > MAX_RESPONSE_SIZE
        ) {
            throw new Error("RESPONSE_TOO_LARGE");
        }

        return response;

    } finally {
        clearTimeout(timeout);
    }
}

// Read response bodies with their own bounded timeout.

async function readResponse(response, type = "json", timeoutMs = TIMEOUT) {
    const controller = new AbortController();

    const timeout = setTimeout(() => {
        controller.abort();
    }, timeoutMs);

    try {
        if (type === "text") {
            const text = await response.text();

            if (Buffer.byteLength(text, "utf8") > MAX_RESPONSE_SIZE) {
                throw new Error("RESPONSE_TOO_LARGE");
            }

            return text;
        }

        const text = await response.text();

        if (Buffer.byteLength(text, "utf8") > MAX_RESPONSE_SIZE) {
            throw new Error("RESPONSE_TOO_LARGE");
        }

        try {
            return JSON.parse(text);
        } catch {
            throw new Error("INVALID_JSON_RESPONSE");
        }

    } finally {
        clearTimeout(timeout);
    }
}

// A combined operation keeps the timeout active through body reading.

async function fetchData(url, options = {}, type = "json", timeoutMs = TIMEOUT) {
    const controller = new AbortController();

    const timeout = setTimeout(() => {
        controller.abort();
    }, timeoutMs);

    try {
        const response = await fetch(url, {
            ...options,
            signal: controller.signal,
            redirect: "error"
        });

        const contentLength = Number(
            response.headers.get("content-length")
        );

        if (
            Number.isFinite(contentLength) &&
            contentLength > MAX_RESPONSE_SIZE
        ) {
            throw new Error("RESPONSE_TOO_LARGE");
        }

        if (!response.ok) {
            return {
                response,
                data: null
            };
        }

        const text = await response.text();

        if (Buffer.byteLength(text, "utf8") > MAX_RESPONSE_SIZE) {
            throw new Error("RESPONSE_TOO_LARGE");
        }

        let data = text;

        if (type === "json") {
            try {
                data = JSON.parse(text);
            } catch {
                throw new Error("INVALID_JSON_RESPONSE");
            }
        }

        return {
            response,
            data
        };

    } finally {
        clearTimeout(timeout);
    }
}

// ======================================
// URL VALIDATION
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
        throw new Error("Invalid URL.");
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
        throw new Error("URL credentials are not supported.");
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
        throw new Error("Internal hostnames are not supported.");
    }

    if (net.isIP(hostname)) {
        throw new Error("IP-address scanning is not supported.");
    }

    if (!hostname.includes(".")) {
        throw new Error("Enter a public domain name.");
    }

    if (hostname.length > 253) {
        throw new Error("Hostname is too long.");
    }

    parsed.hash = "";

    return {
        url: parsed.toString(),
        hostname,
        protocol: parsed.protocol
    };
}

// ======================================
// PUBLIC IP VALIDATION
// ======================================

function isPublicIP(address) {
    try {
        const parsed = ipaddr.process(address);

        return parsed.range() === "unicast";

    } catch {
        return false;
    }
}

// ======================================
// DNS INTELLIGENCE
// ======================================

async function resolveDNS(type, resolver) {
    try {
        const data = await Promise.race([
            resolver(),
            sleep(TIMEOUT).then(() => {
                throw new Error("DNS_TIMEOUT");
            })
        ]);

        return result("success", data);

    } catch (error) {
        return result(
            "unavailable",
            [],
            error.code || error.message || "DNS_LOOKUP_FAILED"
        );
    }
}

async function getDNSRecords(hostname) {
    const queries = {
        A: () => dns.resolve4(hostname),
        AAAA: () => dns.resolve6(hostname),
        CNAME: () => dns.resolveCname(hostname),
        MX: () => dns.resolveMx(hostname),
        NS: () => dns.resolveNs(hostname),
        TXT: () => dns.resolveTxt(hostname)
    };

    const entries = await Promise.all(
        Object.entries(queries).map(async ([type, resolver]) => {
            return [
                type,
                await resolveDNS(type, resolver)
            ];
        })
    );

    return Object.fromEntries(entries);
}

// ======================================
// HOST INSPECTION
// ======================================

async function inspectHost(hostname) {
    try {
        const addresses = await Promise.race([
            dns.lookup(hostname, {
                all: true,
                verbatim: true
            }),

            sleep(TIMEOUT).then(() => {
                throw new Error("DNS_TIMEOUT");
            })
        ]);

        if (!addresses.length) {
            return result("unavailable", [], "NO_ADDRESSES");
        }

        const unique = [
            ...new Map(
                addresses.map(item => [
                    item.address,
                    item
                ])
            ).values()
        ];

        const unsafe = unique.some(
            item => !isPublicIP(item.address)
        );

        if (unsafe) {
            return result(
                "blocked",
                [],
                "NON_PUBLIC_ADDRESS"
            );
        }

        return result("success", unique);

    } catch (error) {
        return result(
            "unavailable",
            [],
            error.code || error.message || "HOST_LOOKUP_FAILED"
        );
    }
}

// ======================================
// RDAP INTELLIGENCE
// ======================================

const RDAP_BOOTSTRAP_URL =
    "https://data.iana.org/rdap/dns.json";

let rdapBootstrapCache = null;
let rdapBootstrapExpiry = 0;

async function getRDAPBootstrap() {
    if (
        rdapBootstrapCache &&
        Date.now() < rdapBootstrapExpiry
    ) {
        return rdapBootstrapCache;
    }

    const { response, data } = await fetchData(
        RDAP_BOOTSTRAP_URL,
        {
            headers: {
                Accept: "application/json"
            }
        }
    );

    if (!response.ok) {
        throw new Error("RDAP_BOOTSTRAP_HTTP_ERROR");
    }

    if (!Array.isArray(data.services)) {
        throw new Error("INVALID_RDAP_BOOTSTRAP");
    }

    rdapBootstrapCache = data.services;
    rdapBootstrapExpiry = Date.now() + 6 * 60 * 60 * 1000;

    return rdapBootstrapCache;
}

function findRDAPServers(domain, services) {
    let bestMatch = null;
    let bestLength = 0;

    for (const service of services) {
        if (!Array.isArray(service) || service.length !== 2) {
            continue;
        }

        const [tlds, servers] = service;

        if (!Array.isArray(tlds) || !Array.isArray(servers)) {
            continue;
        }

        for (const tld of tlds) {
            const suffix = String(tld).toLowerCase();

            if (
                domain === suffix ||
                domain.endsWith("." + suffix)
            ) {
                if (suffix.length > bestLength) {
                    bestLength = suffix.length;
                    bestMatch = servers;
                }
            }
        }
    }

    if (!bestMatch) {
        return [];
    }

    return bestMatch.filter(server => {
        try {
            const parsed = new URL(server);

            return (
                parsed.protocol === "https:" &&
                !parsed.username &&
                !parsed.password
            );
        } catch {
            return false;
        }
    });
}

async function getRDAP(domain) {
    const started = Date.now();

    try {
        const services = await getRDAPBootstrap();

        const servers = findRDAPServers(domain, services);

        if (!servers.length) {
            return {
                status: "unavailable",
                reason: "RDAP_SERVER_NOT_FOUND",
                queried_domain: domain,
                duration_ms: Date.now() - started
            };
        }

        let lastError = "RDAP_REQUEST_FAILED";

        for (const server of servers.slice(0, 3)) {
            try {
                const base = server.endsWith("/")
                    ? server
                    : server + "/";

                const endpoint = new URL(
                    "domain/" + encodeURIComponent(domain),
                    base
                );

                const { response, data } = await fetchData(
                    endpoint.toString(),
                    {
                        headers: {
                            Accept: "application/rdap+json"
                        }
                    }
                );

                if (!response.ok) {
                    lastError = "RDAP_HTTP_" + response.status;
                    continue;
                }

                const entities = Array.isArray(data.entities)
                    ? data.entities.map(entity => ({
                        roles: entity.roles || [],
                        handle: entity.handle || null,
                        name: entity.vcardArray?.[1]?.find(
                            field => field[0] === "fn"
                        )?.[3] || null
                    }))
                    : [];

                const events = Array.isArray(data.events)
                    ? data.events.map(event => ({
                        action: event.eventAction,
                        date: event.eventDate
                    }))
                    : [];

                return {
                    status: "success",
                    source: endpoint.origin,
                    domain: data.ldhName || domain,
                    queried_domain: domain,
                    registrar_entities: entities,
                    events,
                    nameservers: Array.isArray(data.nameservers)
                        ? data.nameservers.map(
                            item => item.ldhName
                        )
                        : [],
                    status_codes: data.status || [],
                    duration_ms: Date.now() - started
                };

            } catch (error) {
                lastError = errorReason(
                    error,
                    error.message === "RESPONSE_TOO_LARGE"
                        ? "RDAP_RESPONSE_TOO_LARGE"
                        : "RDAP_REQUEST_FAILED"
                );
            }
        }

        return {
            status: "unavailable",
            reason: lastError,
            queried_domain: domain,
            duration_ms: Date.now() - started
        };

    } catch (error) {
        return {
            status: "unavailable",
            reason: error.message === "RDAP_BOOTSTRAP_HTTP_ERROR"
                ? error.message
                : errorReason(error, "RDAP_BOOTSTRAP_FAILED"),
            queried_domain: domain,
            duration_ms: Date.now() - started
        };
    }
}

// ======================================
// CERTIFICATE TRANSPARENCY
// ======================================

async function getCertificates(domain) {
    const started = Date.now();

    try {
        const query = encodeURIComponent("%." + domain);

        const endpoint =
            "https://crt.sh/?q=" +
            query +
            "&output=json&exclude=expired";

        const { response, data } = await fetchData(
            endpoint,
            {
                headers: {
                    Accept: "application/json",
                    "User-Agent": "WEBGUARD/2.1 Certificate Intelligence"
                }
            },
            "json",
            CT_TIMEOUT
        );

        if (!response.ok) {
            return {
                status: "unavailable",
                reason: "CT_HTTP_ERROR",
                http_status: response.status,
                duration_ms: Date.now() - started
            };
        }

        if (!Array.isArray(data)) {
            return {
                status: "unavailable",
                reason: "CT_INVALID_RESPONSE",
                duration_ms: Date.now() - started
            };
        }

        const certificates = data
            .slice(0, 50)
            .map(cert => {
                const names = String(
                    cert.name_value || ""
                )
                    .split(/\r?\n/)
                    .map(name => name.trim().toLowerCase())
                    .filter(Boolean);

                return {
                    id: cert.id || null,
                    common_name: cert.common_name || null,
                    issuer: cert.issuer_name || null,
                    not_before: cert.not_before || null,
                    not_after: cert.not_after || null,
                    dns_names: names
                };
            });

        const discoveredDomains = new Set();

        for (const cert of certificates) {
            for (const name of cert.dns_names) {
                const clean = name.replace(/\.$/, "");

                if (
                    clean === domain ||
                    clean.endsWith("." + domain) ||
                    clean === "*." + domain
                ) {
                    discoveredDomains.add(clean);
                }
            }
        }

        return {
            status: "success",
            source: "crt.sh",
            certificate_count: data.length,
            returned_certificate_count: certificates.length,
            discovered_domain_count: discoveredDomains.size,
            discovered_domains: [...discoveredDomains].slice(0, 100),
            certificates,
            duration_ms: Date.now() - started
        };

    } catch (error) {
        return {
            status: "unavailable",
            reason: errorReason(error, "CT_LOOKUP_FAILED"),
            duration_ms: Date.now() - started
        };
    }
}

// ======================================
// GOOGLE SAFE BROWSING
// ======================================

async function checkGoogleSafeBrowsing(url) {
    if (!GOOGLE_API_KEY) {
        return {
            status: "not_configured",
            matches: []
        };
    }

    const started = Date.now();

    try {
        const endpoint =
            "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" +
            encodeURIComponent(GOOGLE_API_KEY);

        const { response, data } = await fetchData(
            endpoint,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    client: {
                        clientId: "webguard",
                        clientVersion: VERSION
                    },
                    threatInfo: {
                        threatTypes: [
                            "MALWARE",
                            "SOCIAL_ENGINEERING",
                            "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"
                        ],
                        platformTypes: ["ANY_PLATFORM"],
                        threatEntryTypes: ["URL"],
                        threatEntries: [{ url }]
                    }
                })
            }
        );

        if (!response.ok) {
            return {
                status: "unavailable",
                reason: "GOOGLE_API_ERROR",
                http_status: response.status,
                matches: [],
                duration_ms: Date.now() - started
            };
        }

        const matches = Array.isArray(data.matches)
            ? data.matches
            : [];

        return {
            status: "success",
            matches,
            match_count: matches.length,
            duration_ms: Date.now() - started
        };

    } catch (error) {
        return {
            status: "unavailable",
            reason: errorReason(error, "GOOGLE_REQUEST_FAILED"),
            matches: [],
            duration_ms: Date.now() - started
        };
    }
}

// ======================================
// URLHAUS
// ======================================

async function checkURLhaus(url) {
    if (!URLHAUS_AUTH_KEY) {
        return {
            status: "not_configured",
            matches: []
        };
    }

    const started = Date.now();

    try {
        const { response, data } = await fetchData(
            "https://urlhaus-api.abuse.ch/v1/url/",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Auth-Key": URLHAUS_AUTH_KEY
                },
                body: new URLSearchParams({ url }).toString()
            }
        );

        if (!response.ok) {
            return {
                status: "unavailable",
                reason: "URLHAUS_HTTP_ERROR",
                http_status: response.status,
                matches: [],
                duration_ms: Date.now() - started
            };
        }

        if (data.query_status === "ok") {
            return {
                status: "success",
                matches: [{
                    id: data.id || null,
                    url_status: data.url_status || null,
                    threat: data.threat || null,
                    date_added: data.date_added || null,
                    tags: data.tags || []
                }],
                match_count: 1,
                duration_ms: Date.now() - started
            };
        }

        if (data.query_status === "no_results") {
            return {
                status: "success",
                matches: [],
                match_count: 0,
                duration_ms: Date.now() - started
            };
        }

        return {
            status: "unavailable",
            reason: "URLHAUS_QUERY_ERROR",
            matches: [],
            duration_ms: Date.now() - started
        };

    } catch (error) {
        return {
            status: "unavailable",
            reason: errorReason(error, "URLHAUS_REQUEST_FAILED"),
            matches: [],
            duration_ms: Date.now() - started
        };
    }
}

// ======================================
// THREAT INTELLIGENCE AGGREGATION
// ======================================

async function getThreatIntelligence(url) {
    const [google, urlhaus] = await Promise.all([
        checkGoogleSafeBrowsing(url),
        checkURLhaus(url)
    ]);

    const providers = {
        google_safe_browsing: google,
        urlhaus
    };

    const providerValues = Object.values(providers);

    const configured = providerValues.filter(
        provider => provider.status !== "not_configured"
    );

    const successful = configured.filter(
        provider => provider.status === "success"
    );

    const matches = configured.flatMap(provider => {
        return Array.isArray(provider.matches)
            ? provider.matches
            : [];
    });

    let status = "not_configured";

    if (configured.length > 0) {
        status = successful.length === 0
            ? "unavailable"
            : successful.length === configured.length
                ? "success"
                : "partial";
    }

    return {
        status,
        providers,
        provider_count: configured.length,
        successful_provider_count: successful.length,
        match_count: matches.length,
        matches
    };
}

// ======================================
// RISK ASSESSMENT
// ======================================

function assessRisk(threatIntel) {
    const providers = Object.values(threatIntel.providers || {});

    const successful = providers.filter(
        provider => provider.status === "success"
    );

    const matches = threatIntel.matches || [];

    if (matches.length > 0) {
        return {
            score: null,
            level: "THREAT_DETECTED",
            explanation:
                "At least one configured threat intelligence provider " +
                "reported a matching indicator. Review the evidence.",
            evidence_count: matches.length,
            confidence: "MATCH_REPORTED",
            coverage: {
                successful_providers: successful.length,
                configured_providers: threatIntel.provider_count
            }
        };
    }

    if (successful.length === 0) {
        return {
            score: null,
            level: "UNDETERMINED",
            explanation:
                "No threat intelligence provider returned a usable result. " +
                "There is insufficient information to assess this target.",
            evidence_count: 0,
            confidence: "INSUFFICIENT_DATA"
        };
    }

    return {
        score: null,
        level: "NO_KNOWN_MATCH",
        explanation:
            "No matching threat indicators were returned by the " +
            "successfully queried providers. This does not establish " +
            "that the website is safe.",
        evidence_count: 0,
        confidence: "LIMITED_PROVIDER_COVERAGE",
        coverage: {
            successful_providers: successful.length,
            configured_providers: threatIntel.provider_count
        }
    };
}

// ======================================
// ROOT
// ======================================

app.get("/", (req, res) => {
    res.json({
        platform: "WEBGUARD",
        version: VERSION,
        backend: "operational",
        documentation: "Know before you click."
    });
});

// ======================================
// HEALTH
// ======================================

app.get("/api/health", (req, res) => {
    res.json({
        status: "healthy",
        service: "webguard-api",
        version: VERSION,
        timestamp: new Date().toISOString()
    });
});

// ======================================
// MODULE STATUS
// ======================================

app.get("/api/status", (req, res) => {
    res.json({
        platform: "WEBGUARD",
        version: VERSION,
        backend: "operational",

        modules: {
            url_validation: "operational",
            dns_intelligence: "operational",
            rdap_intelligence: "operational",
            certificate_transparency: "operational",

            google_safe_browsing: GOOGLE_API_KEY
                ? "configured"
                : "not_configured",

            urlhaus: URLHAUS_AUTH_KEY
                ? "configured"
                : "not_configured",

            redirect_analysis: "disabled_pending_secure_fetch",

            risk_assessment: "operational"
        }
    });
});

// ======================================
// API ANALYSIS
// ======================================

app.post("/api/analyze", scanLimiter, async (req, res) => {
    const started = Date.now();

    try {
        const { url } = req.body || {};

        const target = normalizeURL(url);

        const host = await inspectHost(target.hostname);

        if (host.status !== "success") {
            return res.status(422).json({
                error: "The domain could not be verified as a public host.",
                reason: host.reason,
                domain: target.hostname
            });
        }

        const [
            dnsRecords,
            rdap,
            certificates,
            threatIntel
        ] = await Promise.all([
            getDNSRecords(target.hostname),
            getRDAP(target.hostname),
            getCertificates(target.hostname),
            getThreatIntelligence(target.url)
        ]);

        const report = {
            platform: "WEBGUARD",
            version: VERSION,

            scan: {
                id: require("node:crypto").randomUUID(),
                timestamp: new Date().toISOString(),
                status: "completed",
                duration_ms: Date.now() - started
            },

            target: {
                submitted_url: url,
                normalized_url: target.url,
                domain: target.hostname,
                protocol: target.protocol
            },

            infrastructure: {
                addresses: host.data,
                dns: dnsRecords
            },

            registration: rdap,

            certificate_transparency: certificates,

            threat_intelligence: threatIntel,

            redirect_analysis: {
                status: "disabled",
                reason: "SECURE_REDIRECT_INSPECTION_NOT_IMPLEMENTED"
            },

            risk_assessment: assessRisk(threatIntel),

            disclaimer:
                "No known threat match does not guarantee website safety. " +
                "Certificate Transparency records do not establish that " +
                "a hostname is currently active. Results depend on " +
                "configured provider coverage and availability."
        };

        return res.json(report);

    } catch (error) {
        console.error("Analysis error:", error.message);

        const status = error.message.includes("URL")
            ? 400
            : 500;

        return res.status(status).json({
            error: status === 400
                ? error.message
                : "An internal analysis error occurred."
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

    const status = err.message === "Origin not allowed"
        ? 403
        : err.type === "entity.too.large"
            ? 413
            : 500;

    res.status(status).json({
        error: status === 403
            ? "Origin not allowed."
            : status === 413
                ? "Request body is too large."
                : "An internal server error occurred."
    });
});

// ======================================
// START SERVER
// ======================================

app.listen(PORT, "0.0.0.0", () => {
    console.log(
        "WEBGUARD API v" +
        VERSION +
        " running on port " +
        PORT
    );
});
