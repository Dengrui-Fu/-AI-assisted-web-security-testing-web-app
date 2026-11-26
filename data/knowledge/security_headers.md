# HTTP Security Headers — Reference Guide

## Why Security Headers Matter
HTTP security headers instruct browsers to enable built-in security features. Missing headers are among the most common findings in DAST scans. They are low-effort, high-impact fixes.

## Essential Security Headers

### Content-Security-Policy (CSP)
Controls which resources the browser is allowed to load. Prevents XSS by blocking inline scripts and unauthorized script sources.
```http
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none';
```
- **CWE**: Mitigates CWE-79 (XSS)
- **ZAP Plugin ID**: 10038 — Content Security Policy (CSP) Header Not Set

### Strict-Transport-Security (HSTS)
Forces browsers to use HTTPS for all future requests to the domain. Prevents protocol downgrade attacks and cookie hijacking.
```http
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```
- **CWE**: Mitigates CWE-319 (Cleartext Transmission of Sensitive Information)
- **ZAP Plugin ID**: 10035 — Strict-Transport-Security Header Not Set

### X-Content-Type-Options
Prevents MIME-type sniffing, which can lead to XSS via file uploads.
```http
X-Content-Type-Options: nosniff
```
- **CWE**: Mitigates CWE-16 (Configuration)
- **ZAP Plugin ID**: 10021 — X-Content-Type-Options Header Missing

### X-Frame-Options
Prevents clickjacking by controlling whether the page can be embedded in iframes.
```http
X-Frame-Options: DENY
```
Or use CSP: `frame-ancestors 'none'`
- **CWE**: Mitigates CWE-1021 (Improper Restriction of Rendered UI Layers / Clickjacking)
- **ZAP Plugin ID**: 10020 — X-Frame-Options Header Not Set

### Referrer-Policy
Controls how much referrer information is sent with requests.
```http
Referrer-Policy: strict-origin-when-cross-origin
```
- Prevents leaking sensitive URL paths to third parties
- **ZAP Plugin ID**: 10025 — Information Disclosure — Sensitive Information in HTTP Referrer Header

### Permissions-Policy (formerly Feature-Policy)
Controls which browser features the page can use (camera, microphone, geolocation).
```http
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
```

### Cache-Control (for Sensitive Pages)
Prevents caching of sensitive data in browser or proxy caches.
```http
Cache-Control: no-store, no-cache, must-revalidate, private
Pragma: no-cache
```
- **CWE**: Mitigates CWE-525 (Information Exposure Through Browser Caching)
- **ZAP Plugin ID**: 10015 — Re-examine Cache-control Directives

## Cookie Security Attributes
```http
Set-Cookie: session=abc123; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600
```
- **Secure**: Only sent over HTTPS — ZAP Plugin ID: 10011
- **HttpOnly**: Not accessible via JavaScript — ZAP Plugin ID: 10010
- **SameSite**: CSRF protection — ZAP Plugin ID: 10054

## Implementation Examples

### Python Flask
```python
@app.after_request
def set_security_headers(response):
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response
```

### Nginx
```nginx
add_header Content-Security-Policy "default-src 'self'" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

### Apache .htaccess
```apache
Header always set Content-Security-Policy "default-src 'self'"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
```
