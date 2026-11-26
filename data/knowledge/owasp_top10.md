# OWASP Top 10 — 2021 Edition

## A01:2021 — Broken Access Control
- **CWE**: CWE-200, CWE-284, CWE-285, CWE-639
- **Description**: Restrictions on what authenticated users can do are not properly enforced. Attackers can exploit flaws to access unauthorized functionality or data.
- **Common patterns**: IDOR (modifying `id` params), privilege escalation, forced browsing to admin pages, CORS misconfig, missing function-level access controls.
- **Remediation**: Deny by default; implement server-side access control checks; disable directory listing; log access control failures; rate-limit API access; invalidate JWT tokens on logout.

## A02:2021 — Cryptographic Failures
- **CWE**: CWE-259, CWE-327, CWE-328, CWE-330
- **Description**: Failures related to cryptography that lead to exposure of sensitive data. Formerly "Sensitive Data Exposure."
- **Common patterns**: Transmitting data in cleartext (HTTP, FTP); using weak ciphers (MD5, SHA1, DES); hardcoded passwords; improper certificate validation.
- **Remediation**: Encrypt all data in transit (TLS 1.2+); use strong algorithms (AES-256, bcrypt/scrypt for passwords); don't store sensitive data unnecessarily; disable caching for sensitive responses.

## A03:2021 — Injection
- **CWE**: CWE-79 (XSS), CWE-89 (SQLi), CWE-77 (Command Injection)
- **Description**: User-supplied data is not validated, filtered, or sanitized. Hostile data is sent to an interpreter as part of a command or query.
- **Types**: SQL injection, NoSQL injection, OS command injection, LDAP injection, XSS (cross-site scripting), template injection (SSTI).
- **Remediation**: Use parameterized queries/prepared statements; use ORM safely; validate/sanitize all input; use allowlists for permitted characters; apply context-appropriate output encoding.

## A04:2021 — Insecure Design
- **CWE**: CWE-209, CWE-256, CWE-501, CWE-522
- **Description**: Design and architectural flaws. Not about implementation bugs — about missing or ineffective security controls at the design level.
- **Common patterns**: No rate limiting on sensitive operations; no account lockout; business logic flaws; trust boundary violations.
- **Remediation**: Threat modeling; secure design patterns; reference architectures; unit and integration testing of security controls; paved road methodology.

## A05:2021 — Security Misconfiguration
- **CWE**: CWE-16, CWE-611 (XXE)
- **Description**: Missing or incorrect security hardening across the application stack: cloud, web server, framework, database, OS.
- **Common patterns**: Default credentials; unnecessary features/services enabled; overly verbose error messages; missing security headers; directory listing enabled; XML External Entity (XXE) processing.
- **Remediation**: Hardened build process; minimal platform (no unnecessary features); review configurations; send security headers; automated verification of configurations.

## A06:2021 — Vulnerable and Outdated Components
- **CWE**: CWE-1104
- **Description**: Using components with known vulnerabilities: libraries, frameworks, servers. Includes components with unsupported or outdated versions.
- **Remediation**: Remove unused dependencies; continuously inventory component versions; monitor sources like NVD, CVE; obtain components from official sources; prefer signed packages.

## A07:2021 — Identification and Authentication Failures
- **CWE**: CWE-287, CWE-384, CWE-613
- **Description**: Weaknesses in authentication mechanisms: weak passwords allowed, credential stuffing, session fixation, missing MFA.
- **Common patterns**: Permits brute force; allows default/weak passwords; uses plain text or weakly hashed passwords; missing or ineffective MFA; exposes session IDs in URL.
- **Remediation**: Implement MFA; don't ship default credentials; check passwords against known breached lists; use secure session management; limit failed login attempts.

## A08:2021 — Software and Data Integrity Failures
- **CWE**: CWE-829, CWE-494, CWE-502
- **Description**: Code and infrastructure that does not protect against integrity violations. Includes insecure deserialization and using untrusted plugins/libraries/CDNs.
- **Remediation**: Use digital signatures to verify software/data; use trusted repositories; implement a software supply chain security tool; review code and config changes; ensure CI/CD pipeline has proper segregation and access control.

## A09:2021 — Security Logging and Monitoring Failures
- **CWE**: CWE-778, CWE-117, CWE-223
- **Description**: Without logging and monitoring, breaches cannot be detected. Insufficient logging, unclear log messages, inadequate monitoring, or missing alerting.
- **Remediation**: Log all authentication and access control failures with sufficient context; ensure logs are in a format easily consumed by log management solutions; establish effective monitoring and alerting; establish incident response and recovery plan.

## A10:2021 — Server-Side Request Forgery (SSRF)
- **CWE**: CWE-918
- **Description**: SSRF occurs when a web application fetches a remote resource without validating the user-supplied URL. Allows attackers to send crafted requests from the server.
- **Common patterns**: Fetching URLs from user input; accessing internal services (169.254.169.254 metadata, localhost admin panels); URL scheme manipulation (file://, gopher://).
- **Remediation**: Sanitize and validate all client-supplied input URLs; enforce URL schema, port, and destination allowlists; disable HTTP redirections; don't send raw responses to clients.
