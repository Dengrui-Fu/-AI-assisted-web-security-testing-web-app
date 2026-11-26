# ZAP Scanner Plugin ID Reference

This document maps ZAP scanner plugin IDs to vulnerability types, CWE IDs, and risk levels. Use this to understand what ZAP's scanner findings mean.

## Injection Scanners

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 40018 | SQL Injection | CWE-89 | High |
| 40019 | SQL Injection — MySQL | CWE-89 | High |
| 40020 | SQL Injection — Hypersonic SQL | CWE-89 | High |
| 40021 | SQL Injection — Oracle | CWE-89 | High |
| 40022 | SQL Injection — PostgreSQL | CWE-89 | High |
| 40024 | SQL Injection — SQLite | CWE-89 | High |
| 90018 | Advanced SQL Injection | CWE-89 | High |
| 40012 | Cross Site Scripting (Reflected) | CWE-79 | High |
| 40014 | Cross Site Scripting (Persistent) | CWE-79 | High |
| 40016 | Cross Site Scripting (Persistent) — Prime | CWE-79 | High |
| 40017 | Cross Site Scripting (Persistent) — Spider | CWE-79 | High |
| 90019 | Server Side Code Injection | CWE-94 | High |
| 90020 | Remote OS Command Injection | CWE-78 | High |
| 40003 | CRLF Injection | CWE-113 | Medium |
| 40009 | Server Side Include | CWE-97 | High |
| 90017 | XSLT Injection | CWE-91 | High |
| 40039 | Web Cache Deception | CWE-524 | Medium |

## Authentication & Session

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 10010 | Cookie No HttpOnly Flag | CWE-1004 | Low |
| 10011 | Cookie Without Secure Flag | CWE-614 | Low |
| 10054 | Cookie without SameSite Attribute | CWE-1275 | Low |
| 10110 | Authentication Request Identified | — | Informational |
| 10111 | Authentication Credentials in URL | CWE-598 | High |
| 10012 | Password Autocomplete in Browser | CWE-525 | Low |
| 10057 | Username Hash Found | CWE-284 | Informational |
| 3 | Session ID in URL Rewrite | CWE-200 | Medium |

## Security Headers

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 10035 | Strict-Transport-Security Header Not Set | CWE-319 | Low |
| 10038 | Content Security Policy (CSP) Header Not Set | CWE-693 | Medium |
| 10020 | X-Frame-Options Header Not Set | CWE-1021 | Medium |
| 10021 | X-Content-Type-Options Header Missing | CWE-693 | Low |
| 10036 | Server Leaks Version Information | CWE-200 | Low |
| 10037 | Server Leaks Information via X-Powered-By | CWE-200 | Low |
| 10015 | Re-examine Cache-control Directives | CWE-525 | Low |
| 10025 | Information Disclosure — Sensitive Info in HTTP Referrer | CWE-200 | Informational |
| 10098 | Cross-Domain Misconfiguration | CWE-264 | Medium |
| 10063 | Permissions Policy Header Not Set | — | Low |

## CSRF

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 10202 | Absence of Anti-CSRF Tokens | CWE-352 | Medium |
| 20012 | Anti-CSRF Tokens Check | CWE-352 | Medium |

## SSRF & XXE

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 40046 | Server Side Request Forgery | CWE-918 | High |
| 90023 | XML External Entity Attack | CWE-611 | High |

## Information Disclosure

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 10023 | Information Disclosure — Debug Error Messages | CWE-200 | Low |
| 10024 | Information Disclosure — Sensitive Data in URL | CWE-200 | Informational |
| 10027 | Information Disclosure — Suspicious Comments | CWE-200 | Informational |
| 10032 | Viewstate | CWE-642 | Medium |
| 10040 | Secure Pages Include Mixed Content | CWE-311 | Medium |
| 10049 | Storable and Cacheable Content | CWE-524 | Informational |
| 10050 | Retrieved from Cache | — | Informational |
| 10096 | Timestamp Disclosure | CWE-200 | Low |
| 10109 | Modern Web Application | — | Informational |

## Path Traversal & File Inclusion

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 6 | Path Traversal | CWE-22 | High |
| 7 | Remote File Inclusion | CWE-98 | High |
| 43 | Source Code Disclosure | CWE-541 | Medium |
| 10048 | Remote Code Execution — Shell Shock | CWE-78 | High |

## Directory & Infrastructure

| Plugin ID | Name | CWE | Risk |
|-----------|------|-----|------|
| 0 | Directory Browsing | CWE-548 | Medium |
| 10003 | Vulnerable JS Library | CWE-829 | Medium |
| 10045 | Source Code Disclosure — /WEB-INF | CWE-541 | High |
| 10095 | Backup File Disclosure | CWE-530 | Medium |
| 10047 | HTTPS Content Available via HTTP | CWE-311 | Low |
| 40034 | .htaccess Information Leak | CWE-215 | Medium |
| 40028 | ELMAH Information Leak | CWE-215 | Medium |
