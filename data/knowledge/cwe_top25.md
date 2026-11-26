# CWE Top 25 Most Dangerous Software Weaknesses (2023)

## Memory Safety
- **CWE-787 — Out-of-bounds Write**: Writing data past the boundaries of a buffer. Can cause crashes, code execution. Remediation: Use memory-safe languages; bounds checking; safe string functions.
- **CWE-125 — Out-of-bounds Read**: Reading data past buffer boundaries. Can expose sensitive memory. Remediation: Validate indices; use safe APIs; bounds checking.
- **CWE-416 — Use After Free**: Referencing memory after it has been freed. Leads to crashes or code execution. Remediation: Set pointers to NULL after freeing; use smart pointers.
- **CWE-476 — NULL Pointer Dereference**: Dereferencing a pointer that is NULL. Causes crashes/DoS. Remediation: Always check for NULL before dereferencing.

## Injection
- **CWE-89 — SQL Injection**: Inserting SQL commands into queries via user input. Allows data theft, modification, deletion, or server compromise. Remediation: Parameterized queries; stored procedures; input validation; least privilege DB accounts.
- **CWE-79 — Cross-site Scripting (XSS)**: Injecting client-side scripts into web pages viewed by other users. Types: Reflected, Stored, DOM-based. Remediation: Output encoding; Content-Security-Policy; input validation; use modern frameworks with auto-escaping.
- **CWE-78 — OS Command Injection**: Executing arbitrary OS commands via application input. Remediation: Avoid system calls with user input; use language APIs instead of shell commands; input validation with allowlists.
- **CWE-77 — Command Injection**: Constructing commands using externally-influenced input without neutralizing special characters. Remediation: Input validation; parameterized interfaces; avoid constructing command strings.
- **CWE-94 — Code Injection**: Injecting code that is then executed by the application (e.g., eval(), exec()). Remediation: Never use eval() with user input; sandbox code execution; input validation.

## Authentication & Access Control
- **CWE-287 — Improper Authentication**: Not properly verifying identity claims. Remediation: Use established authentication frameworks; implement MFA; secure password storage.
- **CWE-862 — Missing Authorization**: Not performing authorization checks. Remediation: Check authorization for every request; deny by default; enforce on every server-side endpoint.
- **CWE-863 — Incorrect Authorization**: Authorization check is performed but done incorrectly. Remediation: Centralize authorization logic; test with multiple roles; use RBAC/ABAC.
- **CWE-306 — Missing Authentication for Critical Function**: Sensitive functionality accessible without authentication. Remediation: Require authentication for all sensitive operations.

## Data Handling
- **CWE-20 — Improper Input Validation**: Not validating or incorrectly validating input. The root cause of many injection attacks. Remediation: Validate all input against expected format (type, length, range, pattern); use allowlists.
- **CWE-22 — Path Traversal**: Using user input in file paths without sanitization allows accessing arbitrary files (e.g., `../../etc/passwd`). Remediation: Canonicalize paths; use chroot jails; validate against allowlist of permitted paths.
- **CWE-502 — Deserialization of Untrusted Data**: Deserializing attacker-controlled data can lead to RCE. Remediation: Don't deserialize untrusted data; use safe formats (JSON); implement integrity checks.
- **CWE-434 — Unrestricted Upload of File with Dangerous Type**: Allowing upload of executable files. Remediation: Validate file types server-side; store uploads outside webroot; rename uploaded files.

## Cross-Site & Request Forgery
- **CWE-352 — Cross-Site Request Forgery (CSRF)**: Tricking authenticated users into submitting unintended requests. Remediation: Anti-CSRF tokens; SameSite cookie attribute; verify Origin/Referer headers.

## Information Exposure
- **CWE-200 — Exposure of Sensitive Information**: Unintentional disclosure of sensitive data through error messages, logs, APIs. Remediation: Generic error messages in production; scrub sensitive data from logs; access control on APIs.
- **CWE-269 — Improper Privilege Management**: Not correctly assigning, tracking, or revoking privileges. Remediation: Principle of least privilege; regular privilege audits; role-based access control.

## Configuration & Design
- **CWE-798 — Use of Hard-coded Credentials**: Embedding credentials in source code. Remediation: Use environment variables or secrets management; never commit credentials; use configuration files outside source control.
- **CWE-276 — Incorrect Default Permissions**: Overly permissive default file/resource permissions. Remediation: Apply restrictive permissions by default; follow principle of least privilege.
- **CWE-918 — Server-Side Request Forgery (SSRF)**: Fetching attacker-controlled URLs from the server. Remediation: URL allowlists; block internal IP ranges; validate URL schemes.
- **CWE-190 — Integer Overflow or Wraparound**: Arithmetic operations exceed max value. Remediation: Check for overflow before operations; use safe integer libraries.
- **CWE-400 — Uncontrolled Resource Consumption**: Application does not limit resource usage, enabling DoS. Remediation: Rate limiting; input size limits; timeouts; resource quotas.
