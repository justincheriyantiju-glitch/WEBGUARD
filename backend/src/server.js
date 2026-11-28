"use strict";

// ======================================
// WEBGUARD API
// Version 2.0.0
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

const PORT = process.env.PORT || 3000;

const VERSION = "2.0.0";

const TIMEOUT = 8000;
const CT_TIMEOUT = 15000;

const GOOGLE_API_KEY =
    process.env.GOOGLE_SAFE_BROWSING_KEY;

const URLHAUS_AUTH_KEY =
    process.env.URLHAUS_AUTH_KEY;

// ======================================
// SECURITY CONFIGURATION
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

    origin(origin, callback) {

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
        error: "Too many requests. Try again later."
    }

});

// ======================================
// SHARED HELPERS
// ======================================

async function timedFetch(url, options = {}, timeoutMs = TIMEOUT) {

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

        return response;

    } finally {

        clearTimeout(timeout);

    }

}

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

async function getDNSRecords(hostname) {

    const records = {};

    const queries = [

        ["A", () => dns.resolve4(hostname)],

        ["AAAA", () => dns.resolve6(hostname)],

        ["CNAME", () => dns.resolveCname(hostname)],

        ["MX", () => dns.resolveMx(hostname)],

        ["NS", () => dns.resolveNs(hostname)],

        ["TXT", () => dns.resolveTxt(hostname)]

    ];

    await Promise.all(

        queries.map(async ([type, resolver]) => {

            try {

                const data = await resolver();

                records[type] = result("success", data);

            } catch (error) {

                records[type] = result(

                    "unavailable",

                    [],

                    error.code || "DNS_LOOKUP_FAILED"

                );

            }

        })

    );

    return records;

}

// ======================================
// HOST INSPECTION
// ======================================

async function inspectHost(hostname) {

    try {

        const addresses = await dns.lookup(hostname, {

            all: true,

            verbatim: true

        });

        if (!addresses.length) {

            return result(
                "unavailable",
                [],
                "NO_ADDRESSES"
            );

        }

        const unsafe = addresses.some(

            item => !isPublicIP(item.address)

        );

        if (unsafe) {

            return result(
                "blocked",
                [],
                "NON_PUBLIC_ADDRESS"
            );

        }

        return result("success", addresses);

    } catch (error) {

        return result(

            "unavailable",

            [],

            error.code || "HOST_LOOKUP_FAILED"

        );

    }

}

// ======================================
// RDAP INTELLIGENCE
// IANA BOOTSTRAP
// ======================================

const RDAP_BOOTSTRAP_URL =
    "https://data.iana.org/rdap/dns.json";

let rdapBootstrapCache = null;

let rdapBootstrapExpiry = 0;

async function getRDAPBootstrap() {

    const now = Date.now();

    if (

        rdapBootstrapCache &&

        now < rdapBootstrapExpiry

    ) {

        return rdapBootstrapCache;

    }

    const response = await timedFetch(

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

    const data = await response.json();

    if (!Array.isArray(data.services)) {
        throw new Error("INVALID_RDAP_BOOTSTRAP");
    }

    rdapBootstrapCache = data.services;

    rdapBootstrapExpiry =
        now + (6 * 60 * 60 * 1000);

    return rdapBootstrapCache;

}

function findRDAPServers(domain, services) {

    let bestMatch = null;

    let bestLength = 0;

    for (const service of services) {

        if (

            !Array.isArray(service) ||

            service.length !== 2

        ) {

            continue;

        }

        const [tlds, servers] = service;

        if (

            !Array.isArray(tlds) ||

            !Array.isArray(servers)

        ) {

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

        const servers = findRDAPServers(
            domain,
            services
        );

        if (!servers.length) {

            return {

                status: "unavailable",

                reason: "RDAP_SERVER_NOT_FOUND",

                duration_ms: Date.now() - started

            };

        }

        let lastError = "RDAP_REQUEST_FAILED";

        for (const server of servers) {

            try {

                const base = server.endsWith("/")
                    ? server
                    : server + "/";

                const endpoint = new URL(

                    "domain/" + encodeURIComponent(domain),

                    base

                );

                const response = await timedFetch(

                    endpoint.toString(),

                    {

                        headers: {
                            Accept: "application/rdap+json"
                        }

                    }

                );

                if (!response.ok) {

                    lastError =
                        "RDAP_HTTP_" + response.status;

                    continue;

                }

                const data = await response.json();

                const events = Array.isArray(data.events)

                    ? data.events.map(event => ({

                        action: event.eventAction,

                        date: event.eventDate

                    }))

                    : [];

                const entities = Array.isArray(data.entities)

                    ? data.entities.map(entity => ({

                        roles: entity.roles || [],

                        handle: entity.handle || null

                    }))

                    : [];

                return {

                    status: "success",

                    source: endpoint.origin,

                    domain: data.ldhName || domain,

                    registrar_entities: entities,

                    events,

                    nameservers: Array.isArray(data.nameservers)

                        ? data.nameservers.map(
                            server => server.ldhName
                        )

                        : [],

                    status_codes: data.status || [],

                    duration_ms: Date.now() - started

                };

            } catch (error) {

                lastError = error.name === "AbortError"

                    ? "RDAP_TIMEOUT"

                    : "RDAP_REQUEST_FAILED";

            }

        }

        return {

            status: "unavailable",

            reason: lastError,

            duration_ms: Date.now() - started

        };

    } catch (error) {

        return {

            status: "unavailable",

            reason: error.message === "RDAP_BOOTSTRAP_HTTP_ERROR"

                ? error.message

                : error.name === "AbortError"

                    ? "RDAP_TIMEOUT"

                    : "RDAP_BOOTSTRAP_FAILED",

            duration_ms: Date.now() - started

        };

    }

}

// ======================================
// CERTIFICATE TRANSPARENCY
// crt.sh
// ======================================

async function getCertificates(domain) {

    const started = Date.now();

    const controller = new AbortController();

    const timeout = setTimeout(() => {

        controller.abort();

    }, CT_TIMEOUT);

    try {

        const query = encodeURIComponent("%." + domain);

        const endpoint =

            "https://crt.sh/?q=" +

            query +

            "&output=json&exclude=expired";

        const response = await fetch(endpoint, {

            method: "GET",

            headers: {

                Accept: "application/json",

                "User-Agent":
                    "WEBGUARD/2.0 (Certificate Intelligence)"

            },

            signal: controller.signal,

            redirect: "error"

        });

        if (!response.ok) {

            return {

                status: "unavailable",

                reason: "CT_HTTP_ERROR",

                http_status: response.status,

                duration_ms: Date.now() - started

            };

        }

        const responseText = await response.text();

        let data;

        try {

            data = JSON.parse(responseText);

        } catch {

            return {

                status: "unavailable",

                reason: "CT_INVALID_JSON",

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

        const certificates = data.slice(0, 50).map(cert => ({

            id: cert.id || null,

            common_name: cert.common_name || null,

            issuer: cert.issuer_name || null,

            valid_from: cert.not_before || null,

            valid_until: cert.not_after || null,

            domains: cert.name_value || ""

        }));

        const discoveredDomains = new Set();

        for (const cert of certificates) {

            if (typeof cert.domains !== "string") {
                continue;
            }

            for (const name of cert.domains.split(/\r?\n/)) {

                const clean = name

                    .trim()

                    .toLowerCase()

                    .replace(/\.$/, "");

                if (

                    clean === domain ||

                    clean.endsWith("." + domain)

                ) {

                    discoveredDomains.add(clean);

                }

            }

        }

        return {

            status: "success",

            certificate_count: certificates.length,

            discovered_domain_count:
                discoveredDomains.size,

            discovered_domains: [
                ...discoveredDomains
            ].slice(0, 50),

            certificates,

            duration_ms: Date.now() - started

        };

    } catch (error) {

        return {

            status: "unavailable",

            reason: error.name === "AbortError"

                ? "CT_TIMEOUT"

                : "CT_LOOKUP_FAILED",

            duration_ms: Date.now() - started

        };

    } finally {

        clearTimeout(timeout);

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

        const response = await timedFetch(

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

                        platformTypes: [

                            "ANY_PLATFORM"

                        ],

                        threatEntryTypes: [

                            "URL"

                        ],

                        threatEntries: [

                            { url }

                        ]

                    }

                })

            }

        );

        if (!response.ok) {

            return {

                status: "unavailable",

                reason: "GOOGLE_API_ERROR",

                http_status: response.status

            };

        }

        const data = await response.json();

        return {

            status: "success",

            matches: data.matches || [],

            match_count: (data.matches || []).length,

            duration_ms: Date.now() - started

        };

    } catch (error) {

        return {

            status: "unavailable",

            reason: errorReason(
                error,
                "GOOGLE_REQUEST_FAILED"
            )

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

        const response = await timedFetch(

            "https://urlhaus-api.abuse.ch/v1/url/",

            {

                method: "POST",

                headers: {

                    "Content-Type":
                        "application/x-www-form-urlencoded",

                    "Auth-Key": URLHAUS_AUTH_KEY

                },

                body: new URLSearchParams({

                    url

                }).toString()

            }

        );

        if (!response.ok) {

            return {

                status: "unavailable",

                reason: "URLHAUS_HTTP_ERROR",

                http_status: response.status

            };

        }

        const data = await response.json();

        if (data.query_status === "ok") {

            return {

                status: "success",

                matches: [{

                    id: data.id,

                    url_status: data.url_status,

                    threat: data.threat,

                    date_added: data.date_added,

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

            reason: "URLHAUS_QUERY_ERROR"

        };

    } catch (error) {

        return {

            status: "unavailable",

            reason: errorReason(
                error,
                "URLHAUS_REQUEST_FAILED"
            )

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

    const configured = Object.values(providers).filter(

        provider => provider.status !== "not_configured"

    );

    const matches = configured.flatMap(provider => {

        if (!Array.isArray(provider.matches)) {
            return [];
        }

        return provider.matches;

    });

    return {

        status: configured.length === 0

            ? "not_configured"

            : "partial_or_complete",

        providers,

        provider_count: configured.length,

        successful_provider_count: configured.filter(

            provider => provider.status === "success"

        ).length,

        match_count: matches.length,

        matches

    };

}

// ======================================
// RISK ASSESSMENT ENGINE
// ======================================

function assessRisk(threatIntel) {

    const providers = Object.values(
        threatIntel.providers
    );

    const successful = providers.filter(

        provider => provider.status === "success"

    );

    const matches = threatIntel.matches || [];

    if (matches.length > 0) {

        return {

            score: 95,

            level: "HIGH",

            explanation:

                "At least one configured threat intelligence source " +

                "reported a matching threat indicator.",

            evidence_count: matches.length,

            confidence: "MATCH_REPORTED"

        };

    }

    if (successful.length === 0) {

        return {

            score: null,

            level: "UNDETERMINED",

            explanation:

                "No threat intelligence provider returned a usable result.",

            evidence_count: 0,

            confidence: "INSUFFICIENT_DATA"

        };

    }

    return {

        score: 0,

        level: "NO_KNOWN_MATCH",

        explanation:

            "No matching threat indicators were returned by the " +

            "successfully queried providers. This does not prove " +

            "the website is safe.",

        evidence_count: 0,

        confidence: "LIMITED_PROVIDER_COVERAGE"

    };

}

// ======================================
// PLATFORM ROUTES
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
// HEALTH CHECK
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

            redirect_analysis:
                "disabled_pending_secure_fetch",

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

        // Verify that the domain resolves to public IP addresses.
        const host = await inspectHost(target.hostname);

        if (host.status !== "success") {

            return res.status(422).json({

                error:
                    "The domain could not be verified as a public host.",

                reason: host.reason,

                domain: target.hostname

            });

        }

        // Run intelligence modules concurrently.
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

        // Construct the final intelligence report.
        const report = {

            platform: "WEBGUARD",

            version: VERSION,

            scan: {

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

                reason:
                    "SECURE_REDIRECT_INSPECTION_NOT_IMPLEMENTED"

            },

            risk_assessment: assessRisk(threatIntel),

            disclaimer:

                "No known threat match does not guarantee website safety. " +

                "Results depend on the coverage and availability of " +

                "configured intelligence providers."

        };

        return res.json(report);

    } catch (error) {

        console.error(
            "Analysis error:",
            error.message
        );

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

    console.error(
        "Request error:",
        err.message
    );

    const status = err.message === "Origin not allowed"

        ? 403

        : 500;

    res.status(status).json({

        error: status === 403

            ? "Origin not allowed."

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
