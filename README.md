# 🕷️ SQL Injection & XSS Payload Detector API

> **Version:** v0.0.2 — released **Aug 28, 2026**
> Detect malicious SQL injection (SQLi), XSS, and 8 more attack categories in user inputs or request payloads. Ideal for **WAF integration**, input sanitization, security monitoring, and threat triage.

![SQL Injection & XSS Payload Detector API](https://res.cloudinary.com/ds64xs2lp/image/upload/v1757821332/sql_injection_protection_api_neggam.gif)

---

## Base URL

```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com
```

---

## Release Notes — v0.0.2 (Aug 28, 2026)

**What changed from v0.0.1:**

* **10 attack categories** (was 2): SQLi, XSS, command injection, path traversal, NoSQL injection, SSTI, LDAP injection, formula/CSV injection, CRLF/header injection, open redirect.
* **Evidence-based output** — every match returns the matched `label`, exact `evidence` string, and `weight`.
* **Deep deobfuscation** — iterative URL, HTML-entity, unicode-escape, hex, and Base64 decoding (up to 6 layers) with an `encoding_layers` report.
* **New `severity` field** (`safe / low / medium / high / critical`) alongside the risk category.
* **`recommendations`** — concrete mitigations for every matched category.
* **New endpoints** — category-specific detection, batch detection, deep analysis, URL analysis, header audit, payload database, and encode/decode utilities.
* **BYOK (Bring Your Own Key)** — optional Google Safe Browsing + VirusTotal lookups on `/analyze/url` using your own keys. No server-side keys needed.
* `risk` and `score` remain **backward-compatible** with v0.0.1 responses.

---

## Key Features

* Detect **SQLi, XSS, command injection, path traversal, NoSQL, SSTI, LDAP, formula injection, CRLF injection, and open redirects**.
* Detect **encoded/obfuscated payloads** (URL, Base64, Unicode, Hex, HTML entities) — even nested/multi-layered.
* Returns **risk category** (`safe`, `suspicious`, `exploit attempt`), **severity**, and **risk score (0-100)**.
* Returns **per-match evidence** with matched pattern, label, and the exact matched substring.
* Supports **GET** and **POST** on all scan endpoints.
* **Batch detection** — scan up to 100 inputs in one call.
* Designed for **WAF, security dashboards, input validation, and log triage**.

---

## Additional Features

* Robust **error handling** — all errors return `{"error": "<message>", "version": "v0.0.2"}` with proper HTTP status codes.
* **BYOK integrations** — Google Safe Browsing and VirusTotal (optional, consumer-keyed).
* **HTTP header security audit** — missing security headers + CRLF injection detection.
* **Embedded payload database** — 50+ example payloads across all categories for testing.
* **Encode/decode utilities** — build and reverse obfuscated test payloads.
* **CORS enabled** — callable from browsers and server-side tools.
* JSON response with `input`, `risk`, `severity`, `score`, matches, and recommendations.

---

## Authentication & Headers

Every request is proxied by RapidAPI and must include the standard RapidAPI headers:

```
"x-rapidapi-host": "sql-injection-xss-payload-detector-api.p.rapidapi.com"
"x-rapidapi-key": "YOUR_RAPIDAPI_KEY"
```

**Optional BYOK headers** (only used by `/analyze/url`):

| Header | Description |
| --- | --- |
| `X-GSB-Key` | Your Google Safe Browsing API v4 key. |
| `X-Virustotal-Key` | Your VirusTotal API v3 key. |

---

## Endpoint Overview

| # | Endpoint | Method(s) | Description |
| --- | --- | --- | --- |
| 1 | `/detect` | GET, POST | Full multi-category payload detection |
| 2 | `/detect/sqli` | GET, POST | SQL injection only |
| 3 | `/detect/xss` | GET, POST | XSS only |
| 4 | `/detect/batch` | GET, POST | Detect up to 100 inputs |
| 5 | `/analyze` | GET, POST | Deep analysis (decoded value, entropy, stats) |
| 6 | `/analyze/url` | GET, POST | URL analysis + BYOK threat-intel |
| 7 | `/scan/headers` | GET, POST | HTTP security header audit |
| 8 | `/payloads` | GET | Embedded test payload database |
| 9 | `/utilities/encode` | GET, POST | Base64 / URL / hex / unicode encoding |
| 10 | `/utilities/decode` | GET, POST | Auto-detecting decoder |

---

## 1. Detect Payload — `POST /detect` / `GET /detect`

Detect the risk of a user input string or payload across all 10 attack categories.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| input | string | Yes | User input or payload to check. Max 10,000 chars. | `' OR 1=1--`, `<script>alert(1)</script>`, `../../etc/passwd` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-d '{"input": "' OR 1=1--"}'
```

### Example Response

```json
{
  "input": "' OR 1=1--",
  "risk": "exploit attempt",
  "severity": "high",
  "score": 60,
  "categories": {
    "sqli": true,
    "xss": false,
    "command_injection": false,
    "path_traversal": false,
    "nosql_injection": false,
    "ssti": false,
    "ldap_injection": false,
    "formula_injection": false,
    "crlf_injection": false,
    "open_redirect": false
  },
  "matches": [
    { "category": "sqli", "label": "boolean-based tautology", "evidence": "or 1=1", "weight": 20 },
    { "category": "sqli", "label": "SQL string terminator", "evidence": "'", "weight": 10 },
    { "category": "obfuscation", "label": "encoded / obfuscated payload", "evidence": "", "weight": 10 }
  ],
  "matched_keywords": [],
  "was_obfuscated": false,
  "encoding_layers": [],
  "recommendations": [
    "Use parameterized queries / prepared statements. Never concatenate user input into SQL. Apply least-privilege DB accounts."
  ]
}
```

### GET Request Example

```bash
curl "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect?input=%3Cscript%3Ealert(1)%3C%2Fscript%3E" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY"
```

**Response:**

```json
{
  "input": "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
  "risk": "exploit attempt",
  "severity": "high",
  "score": 70,
  "categories": { "xss": true, "sqli": false },
  "matches": [ { "category": "xss", "label": "script tag injection", "evidence": "<script>", "weight": 30 } ],
  "was_obfuscated": true,
  "encoding_layers": ["url"]
}
```

---

## 2. Detect SQL Injection — `POST /detect/sqli` / `GET /detect/sqli`

Detect SQL injection only: quotes, boolean tautologies, UNION-based, time-based, error-based, stacked queries, and file read/write attempts.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect/sqli
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| input | string | Yes | String to scan for SQLi. Max 10,000 chars. | `1' UNION SELECT @@version--`, `1 AND SLEEP(5)--` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect/sqli" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-d '{"input": "1'\'' UNION SELECT @@version--"}'
```

### Example Response

```json
{
  "input": "1' UNION SELECT @@version--",
  "category": "sqli",
  "risk": "exploit attempt",
  "severity": "critical",
  "score": 85,
  "matches": [
    { "category": "sqli", "label": "UNION-based injection", "evidence": "union select", "weight": 30 },
    { "category": "sqli", "label": "SQL string terminator", "evidence": "'", "weight": 10 }
  ],
  "was_obfuscated": false,
  "encoding_layers": []
}
```

---

## 3. Detect XSS — `POST /detect/xss` / `GET /detect/xss`

Detect cross-site scripting only: script tags, inline event handlers, `javascript:` URIs, dangerous HTML tags, and JS sinks.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect/xss
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| input | string | Yes | String to scan for XSS. Max 10,000 chars. | `<svg/onload=alert(1)>`, `<img src=x onerror=alert(1)>` |

### Example Request (GET)

```bash
curl "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect/xss?input=%3Csvg%2Fonload%3Dalert(1)%3E" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY"
```

### Example Response

```json
{
  "input": "<svg/onload=alert(1)>",
  "category": "xss",
  "risk": "exploit attempt",
  "severity": "high",
  "score": 70,
  "matches": [
    { "category": "xss", "label": "script tag injection", "evidence": "<svg/onload", "weight": 25 },
    { "category": "xss", "label": "malicious JS sink", "evidence": "alert(", "weight": 25 }
  ],
  "was_obfuscated": false,
  "encoding_layers": []
}
```

---

## 4. Batch Detect — `POST /detect/batch` / `GET /detect/batch`

Scan up to **100 inputs** in a single call. Each input is scanned independently; per-input results are returned in order.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect/batch
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| inputs | array | Yes | JSON array of strings to scan (max 100). | `["' OR 1=1--", "<script>alert(1)</script>"]` |
| input (alt) | string | Optional | Multiple `input` query params: `?input=a&input=b` | `?input=a&input=b` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/detect/batch" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-d '{"inputs": ["'\'' OR 1=1--", "<script>alert(1)</script>", "safe text", "../../etc/passwd"]}'
```

### Example Response

```json
{
  "count": 4,
  "results": [
    { "input": "' OR 1=1--", "risk": "exploit attempt", "score": 60 },
    { "input": "<script>alert(1)</script>", "risk": "exploit attempt", "score": 100 },
    { "input": "safe text", "risk": "safe", "score": 0 },
    { "input": "../../etc/passwd", "risk": "exploit attempt", "score": 80 }
  ],
  "errors": []
}
```

---

## 5. Deep Analysis — `POST /analyze` / `GET /analyze`

Full detection plus forensic analysis: decoded value, encoding layers, Shannon entropy, printable-character ratio, and non-ASCII characters. Perfect for WAF log review and threat triage.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/analyze
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| input | string | Yes | String to analyze. Max 10,000 chars. | `%3Cscript%3Ealert(1)%3C%2Fscript%3E` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/analyze" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-d '{"input": "%3Cscript%3Ealert(1)%3C%2Fscript%3E"}'
```

### Example Response

```json
{
  "input": "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
  "risk": "exploit attempt",
  "severity": "high",
  "score": 70,
  "categories": { "xss": true },
  "matches": [ { "category": "xss", "label": "script tag injection", "evidence": "<script>", "weight": 30 } ],
  "was_obfuscated": true,
  "encoding_layers": ["url"],
  "recommendations": [
    "Context-aware output encoding, strict Content-Security-Policy, and sanitize untrusted HTML server-side."
  ],
  "analysis": {
    "original_length": 33,
    "decoded_length": 21,
    "entropy": 3.783,
    "printable_ratio": 1.0,
    "decoded_value": "<script>alert(1)</script>",
    "non_ascii_chars": []
  }
}
```

---

## 6. Analyze URL (BYOK) — `POST /analyze/url` / `GET /analyze/url`

Analyze a URL locally (open redirect, path traversal, CRLF injection, scheme checks) and optionally query external threat-intel providers using **your own keys**. If a key is omitted, that provider is simply skipped — the call never fails.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/analyze/url
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| input | string | Yes | URL to analyze. Scheme auto-added if missing. Max 10,000 chars. | `https://example.com/redirect?url=//evil.com`, `evil.com` |
| X-GSB-Key (header) | string | Optional | Your Google Safe Browsing API v4 key. | `AIzaSy...` |
| X-Virustotal-Key (header) | string | Optional | Your VirusTotal API v3 key. | `0a9f...` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/analyze/url" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-H "X-GSB-Key: YOUR_GOOGLE_SAFE_BROWSING_KEY" \
-H "X-Virustotal-Key: YOUR_VIRUSTOTAL_KEY" \
-d '{"input": "https://example.com/redirect?url=//evil.com"}'
```

### Example Response

```json
{
  "input": "https://example.com/redirect?url=//evil.com",
  "scheme": "https",
  "host": "example.com",
  "path": "/redirect",
  "query": "url=//evil.com",
  "risk": "suspicious",
  "severity": "medium",
  "score": 40,
  "findings": [
    { "label": "redirect parameter", "evidence": "url=//evil.com", "weight": 25 }
  ],
  "was_obfuscated": false,
  "encoding_layers": [],
  "external": {
    "google_safe_browsing": {
      "status": "ok",
      "service": "google_safe_browsing",
      "threat_found": false,
      "matches": []
    },
    "virustotal": {
      "status": "ok",
      "service": "virustotal",
      "url": "https://example.com/redirect?url=//evil.com",
      "stats": { "malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10, "timeout": 0 },
      "malicious": 0,
      "reputation": -7
    }
  },
  "note": "External checks only run when X-GSB-Key / X-Virustotal-Key headers are supplied (BYOK)."
}
```

---

## 7. HTTP Security Header Audit — `POST /scan/headers` / `GET /scan/headers`

Audit a set of HTTP response headers. Reports missing security headers (CSP, HSTS, X-Frame-Options, etc.) and any CRLF/header-injection evidence.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/scan/headers
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| headers | object | Yes | JSON object of header name → value. | `{"Content-Security-Policy": "default-src 'self'", "Set-Cookie": "sid=abc"}` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/scan/headers" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-d '{"headers": {"Content-Security-Policy": "default-src '\''self'\''", "X-Frame-Options": "DENY", "Set-Cookie": "sid=abc; HttpOnly"}}'
```

### Example Response

```json
{
  "headers": {
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "set-cookie": "sid=abc; HttpOnly"
  },
  "missing_security_headers": [
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy"
  ],
  "security_headers_present": {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY"
  },
  "injection_found": {},
  "recommendations": [
    "Missing security headers: Strict-Transport-Security, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy"
  ]
}
```

---

## 8. Test Payload Database — `GET /payloads`

Return embedded example payloads grouped by attack category. Great for testing the API or building lab environments.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/payloads
```

**Method:** `GET`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| category | string | Optional | Filter to one category. | `xss`, `sqli`, `path_traversal` |
| limit | integer | Optional | Max payloads per category (default 100). | `3` |

### Example Request (GET)

```bash
curl "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/payloads?category=xss&limit=3" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY"
```

### Example Response

```json
{
  "count": 3,
  "limit": 3,
  "categories": {
    "xss": [
      "<script>alert(1)</script>",
      "<img src=x onerror=alert(1)>",
      "<svg/onload=alert(1)>"
    ]
  }
}
```

Available categories: `sqli`, `xss`, `command_injection`, `path_traversal`, `nosql_injection`, `ssti`, `ldap_injection`, `formula_injection`, `crlf_injection`, `open_redirect`.

---

## 9. Encode Text — `POST /utilities/encode` / `GET /utilities/encode`

Encode any text into Base64, URL-encoded, hex, and/or unicode-escape forms. Useful for building obfuscated test payloads.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/utilities/encode
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| input | string | Yes | Text to encode. Max 10,000 chars. | `hello`, `' OR 1=1--` |
| encodings | array | Optional | Encodings to apply. Defaults to all four. | `["base64"]`, `["base64","url","hex","unicode"]` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/utilities/encode" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-d '{"input": "hello", "encodings": ["base64", "url", "hex", "unicode"]}'
```

### Example Response

```json
{
  "input": "hello",
  "encodings": {
    "base64": "aGVsbG8=",
    "url": "hello",
    "hex": "0x68656c6c6f",
    "unicode": "\\u0068\\u0065\\u006c\\u006c\\u006f"
  }
}
```

---

## 10. Decode Text — `POST /utilities/decode` / `GET /utilities/decode`

Automatically decode obfuscated input. Iteratively applies URL, HTML-entity, unicode-escape, hex, and Base64 decoders (up to 6 layers) and reports which encodings were detected.

**Full URL:**
```
https://sql-injection-xss-payload-detector-api.p.rapidapi.com/utilities/decode
```

**Method:** `POST` (also `GET`)
**Content-Type:** `application/json`

### Parameters

| Name | Type | Required | Description | Example(s) |
| --- | --- | --- | --- | --- |
| input | string | Yes | Encoded string to decode. Max 10,000 chars. | `%3Cscript%3Ealert(1)%3C%2Fscript%3E`, `aGVsbG8=` |

### Example Request (POST)

```bash
curl -X POST "https://sql-injection-xss-payload-detector-api.p.rapidapi.com/utilities/decode" \
-H "Content-Type: application/json" \
-H "x-rapidapi-host: sql-injection-xss-payload-detector-api.p.rapidapi.com" \
-H "x-rapidapi-key: YOUR_RAPIDAPI_KEY" \
-d '{"input": "aGVsbG8="}'
```

### Example Response

```json
{
  "input": "aGVsbG8=",
  "decoded": "hello",
  "encoding_layers": ["base64"],
  "was_obfuscated": true
}
```

---

## Risk Scores & Severity

Risk is a 0–100 score computed from weighted pattern matches (capped at 100).

| Score | `risk` | `severity` |
| --- | --- | --- |
| 80–100 | exploit attempt | critical |
| 50–79 | exploit attempt | high |
| 20–49 | suspicious | medium |
| 10–19 | suspicious | low |
| 0–9 | safe | safe |

---

## Error Handling

All errors return a consistent JSON shape with the appropriate HTTP status code:

```json
{
  "error": "<message>",
  "version": "v0.0.2"
}
```

| Code | Meaning |
| --- | --- |
| 400 | Missing/invalid `input`, unknown payload category, no headers for audit |
| 404 | Endpoint not found |
| 405 | Method not allowed |
| 500 | Internal error |

---

## Notes

* `input` is limited to **10,000 characters** per call.
* `/detect/batch` accepts at most **100 inputs** per call.
* BYOK provider keys are **never stored** — they are used only for the current request and forwarded to the provider.
* The URL supplied to `/analyze/url` is forwarded to the selected threat-intel provider(s) when keys are provided.
