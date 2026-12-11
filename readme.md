# UFCE87-15-3: Zero-Trust Hardening & DISA STIG Compliance Assessment of a Multi-Container Secrets Vault (Application 7)

![Python](https://img.shields.io/badge/Python-3.13--alpine-blue)
![Nginx](https://img.shields.io/badge/Nginx-1.30.8%20Alpine%20(non--root)-green)
![Security](https://img.shields.io/badge/Compliance-DISA%20STIG%20%7C%20NIST%20SP%20800--52r2-critical)
![CI/CD](https://img.shields.io/badge/CI%2FCD-Jenkins%20DevSecOps-orange)
![Status](https://img.shields.io/badge/Pipeline-Passing-brightgreen)

---

## Contents
1. Executive Summary (non-technical)
2. Methodology & Tool Justification
3. Identified Vulnerabilities (baseline)
4. Compliance Assessment (baseline)
5. Changes Made
6. Testing & Validation
7. Iterative Security Assessment
8. Accepted Risks & Compliance Exceptions
9. Evaluation of Outcomes (before vs after)
10. CI/CD Pipeline (Jenkins)
11. Repository Layout & How to Run
12. Presentation Plan, Contributions, Gen-AI Disclosure & References

---

## 1. Executive Summary (Non-Technical)

The problem. Company X's secrets vault stored passwords and API keys (`db_password`, `billing_api_key`) but:
* Anyone could read or change any secret without logging in.
* Secrets crossed the network unencrypted (port 443 was served as plain HTTP) and sat unencrypted in memory.
* The master key was written into the code (`vault-master-2024`) and therefore into the container image.
* Both containers ran as administrator (root) and the logs did not record who did what, from where, or when.

What we did. We assessed the vault with scanning, fuzzing and manual testing, checked it against U.S. DoD security standards (DISA STIGs/SRGs) and NIST TLS guidance, then rebuilt it so that:
* Every connection is encrypted (HTTPS only, TLS 1.2/1.3 with NIST-recommended ciphers) and every stored secret is encrypted.
* Every user must log in with a personal token, and three roles (reader, writer, admin) limit what each person can do.
* Every action is logged with the user, their IP address, the outcome and a UTC timestamp.
* Containers run as non-administrator users on read-only file systems with no ability to install software.
* An automated pipeline re-checks security on every change and blocks deployment if a check fails.

The result. Critical and High vulnerabilities in both container images fell from 183 to 0, all original features still work, five new features were added, and the CI pipeline proved its value by catching five newly patchable Critical CVEs that were then fixed before deployment.

---

## 2. Methodology & Tool Justification

### 2.1 Approach
We followed an iterative assess → harden → retest cycle (detailed in Section 7), using two lab machines:

| Machine | Role |
| :--- | :--- |
| Ubuntu VM | Target host running the Docker Compose stack; local image analysis (Grype, dive), STIG Viewer 3, Jenkins |
| Kali VM | External attacker/tester: nmap, dirb, ffuf, OWASP ZAP, openssl, curl |

Testing combined black-box (external scanning and exploitation from Kali), white-box (code review, image layer forensics, reachability analysis) and compliance (STIG Viewer checklists) perspectives, so that tool output was always confirmed by manual evidence.

### 2.2 Tool Selection & Rationale

| Tool | Activity (brief requirement) | Why chosen | Alternatives considered |
| :--- | :--- | :--- | :--- |
| `nmap -sTV`, `ssl-enum-ciphers` | Service enumeration, version and TLS discovery | Standard, scriptable; `ssl-enum-ciphers` independently grades every protocol and cipher the server accepts | Netcat, `sslscan` |
| `dirb`, `ffuf` | Fuzzing and input testing | `dirb` for route discovery; `ffuf` to fuzz secret names and form inputs with JSON output for before/after comparison | Gobuster, Nikto |
| OWASP ZAP | Automated vulnerability scanning (DAST), traffic interception | Shows plaintext secrets in transit, replays/modifies requests (integrity test), active scan + report; headless baseline mode used in CI | Burp Suite Community (throttled scanner) |
| `curl`, `openssl s_client` | Manual exploit proofs, exact status-code and TLS checks | Precise, repeatable evidence (e.g. TLS 1.1 handshake rejected with alert 70) | Browser-only testing |
| Grype + `jq` | CVE identification (SCA) | Fast image scanning with JSON output for counting and triage; EPSS scores aid prioritisation; `--fail-on` gate for CI | Trivy, Docker Scout |
| `dive`, `docker history`, `docker inspect` | Image layer forensics, privilege checks | Proved the master key was baked into an image layer; verifies non-root, read-only, dropped capabilities | Manual `docker save` extraction |
| Bandit | Static analysis (SAST) of Python | Python-specific; directly detects two baseline flaws (B105 hardcoded password, B104 bind-all) | Semgrep |
| pytest | Functional & security regression testing | Encodes every control as a repeatable test | Manual `curl` suite only |
| DISA STIG Viewer 3 | Compliance assessment | Official DISA tool producing auditable checklists | OpenSCAP (host-OS focused) |
| Jenkins | Iterative, automated re-assessment (CI/CD) | Taught in the module; pipeline defined as code (`Jenkinsfile`); runs entirely on the lab VM | GitHub Actions (third-party infrastructure) |

---

## 3. Identified Vulnerabilities (Baseline)

### 3.1 Baseline environment
* Nginx (`nginx:alpine`, 69.04 MB) running as root, `listen 443;` without `ssl` (plain HTTP on the HTTPS port) with TLS settings only as commented-out placeholders and the version banner exposed.
* Flask (`majidockerid/uwe:application8`, Debian trixie, 134.94 MB, Python 3.10.21) running the Werkzeug development server as root via `app.run(host='0.0.0.0')`, serving `GET /get/<name>` and `POST /set`.
* Secrets held in a plain Python dictionary beside a hardcoded `MASTER_KEY = "vault-master-2024"`.
* Unpinned dependency (`flask`) in `requirements.txt`.

### 3.2 Findings, impact and risk
Risk = Likelihood (1–5) × Impact (1–5).

| ID | Vulnerability (CWE) | Evidence / proof of concept | Impact | Risk |
| :--- | :--- | :--- | :--- | :---: |
| F-01 | Missing authentication & access control (CWE-306/862) | `ffuf` fuzzing of `/get/FUZZ` returned 200 with the values of `db_password` and `billing_api_key`; ZAP Request Editor overwrote a secret anonymously via `POST /set` | Total loss of confidentiality and integrity of every secret | 5×5 = 25 |
| F-02 | Hardcoded key & credentials (CWE-798/259) | `MASTER_KEY` and seed secrets in `flask_app.py`, visible in the image layer with `dive`; Bandit B105 | Anyone with the image or source has the secrets, without running the app | 5×5 = 25 |
| F-03 | Cleartext transmission (CWE-319) | Original `nginx.conf` had `listen 443;` without `ssl` (certificate lines commented out, Dockerfile `#TODO`). Proof on the rebuilt original stack: `curl http://localhost:443/` → 200 (plain HTTP accepted on the "HTTPS" port) while `curl https://localhost:443/` → TLS handshake failed. The triage `nmap -sV` labelled 443 as `ssl/http` from port hints, which is why it was verified directly | Network eavesdropping reveals secrets | 4×5 = 20 |
| F-04 | Secret enumeration via error codes (CWE-209/204) | Unknown names returned 500 (`KeyError`), known names 200, allowing attackers to map which secrets exist | Information disclosure aiding targeted attacks | 4×3 = 12 |
| F-05 | Cleartext storage & names in URLs (CWE-312/598) | Plain dictionary in memory; secret names in the URL path end up in access logs and browser history | Exposure via memory dumps and logs | 3×4 = 12 |
| F-06 | Privileged, writable containers (CWE-250) | `docker exec … id` → `uid=0(root)`; writable root filesystem; `pip`/`apk` present | Container compromise gives root and tool installation | 3×4 = 12 |
| F-07 | Development server bound to all interfaces (CWE-605/489) | `app.run(host='0.0.0.0')`; Bandit B104; Werkzeug dev server not built for production | Fragile server; debugger exposure if `FLASK_DEBUG` were set | 3×4 = 12 |
| F-08 | Missing security headers, version disclosure, no CSRF (CWE-693/200/352) | ZAP: Medium – absence of anti-CSRF tokens, CSP not set, missing anti-clickjacking header; Low – `Server` header leaks version, HSTS not set, `X-Content-Type-Options` missing; Info – re-examine Cache-Control | Clickjacking, CSRF, targeted exploits | 3×3 = 9 |
| F-09 | No input validation / size limits (CWE-20) | `ffuf` special-character fuzzing and a 500 KB value on `/set` were accepted | Abuse, injection of arbitrary content, resource exhaustion | 3×3 = 9 |
| F-10 | Insufficient audit logging (CWE-778) | DEBUG-level plain-text logs, local time, no user, no client IP, no outcome | No accountability or forensic trail | 3×3 = 9 |
| F-11 | Unnecessary, insecure host services | Triage `nmap` of the VM showed Telnet open on 23/tcp (unencrypted remote login) and SSH on 22/tcp; Apache2 was also installed and later blocked Nginx from binding port 80 | Cleartext credential capture via Telnet; extra attack surface and version disclosure | 3×4 = 12 |

Malicious code check (no indicators found): run against the supplied base image `majidockerid/uwe:application8` and the original source (first Git commit). (a) `docker history --no-trunc`: the only `wget` calls are the official Python image downloading the Python source from python.org with SHA-256 and GPG signature verification; no other downloads, encoded payloads, SSH keys or cron additions. (b) `docker inspect`: runs `gunicorn app:app` as root (no `USER`, recorded as F-06). (c) Inside the image: only `root` and the standard Debian `sync` account have shells; `/etc/cron.daily` holds only the stock Debian `apt-compat` and `dpkg` jobs; installed packages are only Flask 3.0.3 and its dependencies, gunicorn 21.2.0, pip, setuptools and wheel. (d) Original `flask_app.py`, Dockerfiles, compose file and requirements contain no `eval`, `exec`, `os.system`, `subprocess`, `pickle`, raw sockets, base64 decoding or download commands. The supply-chain concerns were the outdated, unpatched packages (Section 3.3) and the unpinned dependency, not malicious code.

### 3.3 CVE identification (Grype) and reachability triage

| Image | Critical | High | Medium | Low | Negligible / Unknown | Total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Flask (baseline) | 2 | 110 | 128 | 34 | 58 | 332 |
| Nginx (baseline) | 16 | 55 | 10 | 0 | 0 | 81 |

Triage compared each Critical/High package against what the application actually imports and loads (`os`, `logging`, `flask`). OS libraries such as `libx11`, `libxslt`, `curl` and `brotli-libs` had no execution path from the app (lower contextual risk), while runtime components (OpenSSL, libc/musl, Flask/Werkzeug) were reachable. Because most findings came from the heavy base images, the remediation decision was to replace the base images (Section 5) rather than patch packages one by one. CVSS v3.1 vectors were recorded per finding, distinguishing `S:U` (impact confined to the component) from `S:C` (impact crosses a boundary, e.g. container to host).

---

## 4. Compliance Assessment (Baseline)

### 4.1 Applicable standards and relevance

| Standard | Why it applies |
| :--- | :--- |
| DISA Web Server SRG V4R5 | Nginx is the web server/ingress. No Nginx-specific DISA STIG exists, so the SRG applies directly |
| DISA Application Security & Development (ASD) STIG | Governs the Flask application: authentication, secret storage, error handling, input validation and audit logging |
| NIST SP 800-52 Rev. 2 | Mandated by the scenario for TLS protocol versions and cipher suites |
| Container Platform SRG | The stack runs on Docker: non-root execution, minimal images, image provenance |
| General Purpose Operating System SRG | Alpine and Debian base images have no product STIG, so the generic OS SRG applies (minimal packages, no unnecessary services) |

Checklists were created in DISA STIG Viewer 3 for the Web Server SRG V4R5. In the final checklist every one of the 126 rules is marked Not a Finding, Open (with an exception reference and fix timeline) or Not Applicable, each with rule-specific evidence or justification in *Finding Details*. The baseline checklist records the original stack's Open findings; rules not separately evidenced for the original stack are marked *Not Reviewed* rather than guessed.

### 4.2 Baseline non-compliance (core controls evaluated)
The Web Server SRG V4R5 checklist (126 rules) was completed in STIG Viewer for the original stack (`baseline_Web_Server_SRG_v4r5.cklb`): 37 Open, 38 Not Applicable (each with a rule-specific reason, e.g. features such as sessions that did not exist yet) and 51 not separately evidenced. The 17 core Open rules below drove the remediation (3 CAT I, 14 CAT II); the other 20 Open rules (e.g. no TLS version, development server, root accounts, local-time logs, outdated packages) are recorded in the checklist.

| Rule | Cat | Requirement | Baseline evidence |
| :--- | :---: | :--- | :--- |
| V-206434 | I | Encrypt data in transit with approved TLS | `listen 443;` without `ssl`; `curl http://…:443` → 200, HTTPS handshake fails |
| V-206387 | I | Encrypt credentials/secrets during transmission | Secret lookup `GET /get/<name>` over plain HTTP, secret name in URL |
| V-279029 | I | Use a vendor-supported, patched web server version | Baseline images: Flask 332 CVEs (2 Critical), Nginx 81 CVEs (16 Critical) |
| V-206407 | II | Encrypt information at rest | Plaintext dictionary; `MASTER_KEY` hardcoded and in an image layer |
| V-206355 | II | Enforce authorisation / access control | No roles; anyone can read, write or overwrite |
| V-206394 | II | Prevent anonymous access | `ffuf` disclosed 2 secrets anonymously (200) |
| V-206384 | II | Protect system resources from hosted applications | Both containers ran as root (UID 0) with writable root filesystems |
| V-206360 | II | Log date and time of events (UTC) | Local-time plain-text logs |
| V-206361 | II | Log where in the system the event occurred | No route/component fields |
| V-206363 | II | Log the real client IP behind a proxy | Flask saw only the Nginx container IP |
| V-206364 | II | Log the outcome of events | "retrieved" logged even when the request failed with 500 |
| V-206365 | II | Log the identity of the user | No authentication, no identity |
| V-206386 | II | Listen on a specified IP/port; trusted proxy headers | `X-Forwarded-For` appended (client-spoofable) |
| V-206412 | II | Minimise information disclosure | `Server: nginx/x.y.z` banner; HTTP 500 errors |
| V-239371 | II | Approved cryptographic modules/algorithms | No NIST SP 800-52r2 cipher restrictions |
| V-206388 | II | RFC 5280 certificate path validation / approved PKI | No trusted certificate |
| V-206430 | II | Client certificates only from approved PKI | No trusted certificate (re-assessed as N/A; see Section 9.2) |

The Container Platform and GPOS SRG findings (root execution, package managers in images, unnecessary host service) are recorded as F-06 and F-11 in Section 3.2.

---

## 5. Changes Made

Each change is mapped to the finding (F-xx) or rule it addresses.

### 5.1 Secrets handling (F-02, F-05)
* Removed `MASTER_KEY` and the `SECRETS` dictionary from the code. Six secrets (`vault_master_key`, `flask_session_key`, `vault_tokens.json`, `vault_seed.json`, `tls.crt`, `tls.key`) are supplied at runtime as Docker secrets at `/run/secrets/`, owner-read-only (`0400`), and each service receives only the secrets it needs. The app fails closed if a secret is missing.
* Secret values are encrypted in memory with Fernet (AES-128-CBC + HMAC-SHA256); a `threading.Lock` makes the store thread-safe.
* `secrets/` and `logs/` excluded via `.gitignore` and `.dockerignore`, so they can never reach git or an image layer.

### 5.2 Authentication & authorisation (F-01, F-08)
* Personal tokens (`v7_<user>_<43 random chars>`) stored only as SHA-256 hashes, compared in constant time (`hmac.compare_digest`) to prevent timing attacks.
* Three-role RBAC: `reader` (look up, search), `writer` (+ store), `admin` (+ delete), enforcing least privilege and separation of duties. Unauthenticated → `401`, insufficient role → `403`.
* Browser sessions: `Secure`, `HttpOnly`, `SameSite=Strict` cookie, 15-minute timeout, session cleared on login (prevents session fixation).
* CSRF protection: per-session token required on every browser POST/DELETE.

### 5.3 Input validation & error handling (F-04, F-09, F-07)
* Allow-list validation: names `^[a-z0-9][a-z0-9_.-]{0,63}$`, values ≤ 4,096 characters, expiry 60 s – 30 days, request body ≤ 16 KB.
* Uniform JSON errors (`400`/`401`/`403`/`404`/`413`/`429`); unknown and expired secrets both return the same `404`; a catch-all handler prevents stack traces.
* The development server was removed; the app runs under gunicorn (1 worker, 4 threads so all threads share the in-memory store) with debug disabled.

### 5.4 Functionality enhancements

| Feature | Endpoint / UI |
| :--- | :--- |
| Look up (original, now safer) | `POST /api/secrets/lookup` (name sent in the request body, never the URL) |
| Store (original) + expiry | `POST /api/secrets` with `ttl_seconds` (1 hour / 24 hours / 7 days in the UI) |
| Search | `GET /api/secrets?q=` (returns names, owners and expiry, never values) |
| Delete | `DELETE /api/secrets/<name>` (admin only, with confirmation prompt in the UI) |
| Login/logout & role-aware UI | Forms shown according to role; permissions summary; colour-coded results; plain-English errors |
| Health check | `GET /healthz`, used by Docker's `HEALTHCHECK` |

All UI JavaScript and CSS moved to `static/` files (no inline code) so a strict CSP can be enforced; results are rendered with `textContent` to neutralise stored XSS.

### 5.5 TLS & ingress (F-03, F-08)
* `listen 8443 ssl`, TLS 1.2 and 1.3 only; TLS 1.2 suites restricted to ECDHE + AES-GCM; TLS 1.3 suites set explicitly (`TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`) because `ssl_ciphers` does not control TLS 1.3. ChaCha20-Poly1305 deliberately excluded, as it is not FIPS-approved and therefore not on NIST SP 800-52r2's list. NIST curves only (`secp384r1`, `prime256v1`); session tickets disabled.
* Port 80 serves only a `301` redirect to HTTPS.
* Headers: HSTS (`max-age=63072000; includeSubDomains`), CSP (`default-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and (added in cycle 5) `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy` and `Permissions-Policy`; `server_tokens off`.
* Rate limit 10 requests/s per IP (burst 20, `429`), 16 KB body limit, request timeouts, only `GET/POST/DELETE` allowed.
* Nginx overwrites `X-Forwarded-For` with the real client IP; Flask trusts exactly one proxy hop (`ProxyFix`), so logged IPs cannot be spoofed.

### 5.6 Logging (F-10)
* Flask: structured JSON audit log at INFO level with UTC `Z` timestamps, `request_id`, `src_ip`, `user`, `method`, `route`, `status` and `outcome` for every request, plus dedicated security events (`login_success`, `login_failure`, `logout`, `access_denied` with reason, `csrf_rejected`, `secret_read`, `secret_stored`, `secret_deleted`, `secret_search`, `application_start`). Secret values and tokens are never logged.
* Nginx: JSON access log with client IP, status, upstream and negotiated TLS protocol/cipher.
* Log directories owned by the service user, mode `0750`; files `0640`; Docker logs rotated (5 × 10 MB).

### 5.7 Container & host hardening (F-06, F-11, CVEs)
* Flask image: multi-stage `python:3.13-alpine` build; `pip` and `apk` removed; runs as `appuser` (UID 10001) with no shell; app code owned by root and read-only to the app; pinned dependencies.
* Nginx image: official `nginx:1.30.8-alpine` (patched release; see Section 7), `apk` removed, runs as `nginx` (UID 101).
* Runtime (Compose): `read_only: true`, `noexec,nosuid,nodev` tmpfs for `/tmp`, `cap_drop: [ALL]`, `no-new-privileges:true`, memory/CPU/PID limits, Flask on an internal network with no internet access and no published port, health-checked start-up ordering.
* Host (F-11): Telnet was still listening on `0.0.0.0:23` via `inetd`/`openbsd-inetd`. The `telnetd` package was purged and both inetd services disabled; Apache2 was stopped and disabled earlier. Retest: `ss -tlnp` shows nothing on port 23, and only Docker's published ports (80/443) remain.

---

## 6. Testing & Validation

### 6.1 Vulnerability retesting (same tests as baseline)

| Test | Baseline | After |
| :--- | :--- | :--- |
| `nmap -sTV` | 22 ssh, 23 telnet, 443 (labelled `ssl/http` but plain HTTP; see F-03), `nginx 1.31.7` version shown | `443/tcp ssl/http nginx` (no version); `80` redirect only; Flask port not reachable |
| `nmap --script ssl-enum-ciphers` | No TLS | TLS 1.2 + 1.3 only, all AES-GCM, grade A |
| `openssl s_client -tls1_1` | n/a | Rejected by server (`alert protocol version`, alert 70) |
| `ffuf` secret-name fuzzing | 2 secrets disclosed (200) | 401 for every attempt |
| ZAP plaintext capture | `name=…&value=…` visible | Only TLS-encrypted traffic |
| ZAP alerts (High / Medium / Low / Info) | 0 / 3 / 3 / 1 (manual ZAP scan of the original app) | 0 / 0 / 0 / 6 (CI baseline scan, ZAP 2.17.1, 7 Dec 2026, after cycle 5) |
| `dive` / secret grep in image | `MASTER_KEY` in a layer | No secrets in any layer |
| `docker exec … id` | `uid=0(root)` | `uid=10001(appuser)`, `uid=101(nginx)` |
| `touch /app/x` | Succeeds | `Read-only file system` |
| Bandit | 2 findings (B105, B104) | 0 findings |
| Grype Critical + High | 183 | 0 |

### 6.2 Functional validation
Tested in the browser (Kali Firefox over HTTPS) and with `curl` using each role's token:

| Test | Expected | Result |
| :--- | :--- | :--- |
| Page loads over HTTPS; HTTP redirects | 200 / 301 | Pass |
| Look up seed secret (reader) | 200 + value | Pass |
| Store secret with expiry (writer) | 201 | Pass |
| Reader stores / writer deletes | 403 / 403 | Pass |
| Admin deletes | 204 (then 404) | Pass |
| No token / invalid token | 401 | Pass |
| Unknown name / invalid name (`../etc`) | 404 / 400 | Pass |
| Oversized value / body | 400 / 413 | Pass |
| Expired secret | 404 | Pass |
| Search | Names, owners, expiry (no values) | Pass |
| Browser POST without CSRF token | 403 | Pass |
| Stored value `<b>hi</b>` displayed | Shown as text, not rendered | Pass (XSS neutralised, 0 CSP errors) |
| Session cookie flags | Secure, HttpOnly, SameSite=Strict | Pass |
| Audit log | UTC, Kali IP, user, outcome; no secret values | Pass |

The same checks are automated as 17 pytest tests run on every build (Section 10).

### 6.3 Triage of the ZAP scans in CI
The first CI ZAP baseline scan (cycle 4) reported 0 High, 0 Medium, 4 Low and 6 Informational alerts. Every alert was reviewed rather than accepted blindly, and the Low findings were fixed in cycle 5:

| Alert (cycle 4) | Risk | Assessment | Cycle 5 action |
| :--- | :--- | :--- | :--- |
| Cross-Origin-Embedder/Opener/Resource-Policy header missing | Low | Browser-isolation headers limiting cross-origin data leaks; not exploitable alone given CSP, `X-Frame-Options: DENY` and `SameSite=Strict` | Added `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: same-origin` |
| Permissions-Policy header not set | Low | The vault uses no camera/microphone/location APIs; deny-all is cheap hardening | Added `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| Information Disclosure – Sensitive Information in URL | Informational | ZAP's spider submitted the login form as `/?token=ZAP` because the form had no `method`; real logins are POSTed by `vault.js` | Added `method="post"` to the login, lookup, store and delete forms |
| Suspicious Comments | Informational | Developer comments in `vault.js` mention "token"; no secrets present (false positive) | None needed |
| Session Management Response Identified, Modern Web Application, Non-Storable Content, Re-examine Cache-control | Informational | Expected behaviour: session cookie on login, JavaScript front end, deliberate `Cache-Control: no-store` so secret values are never cached | None needed |

Cycle 5 result: ZAP 0 High / 0 Medium / 0 Low / 6 Informational; all 8 security headers confirmed with `curl -skI`; application retested in the browser with no CSP or cross-origin errors.

---

## 7. Iterative Security Assessment

| Cycle | Activities | What it revealed | Action taken |
| :---: | :--- | :--- | :--- |
| 1: Baseline | Deploy original stack; nmap, dirb, ffuf, ZAP, Grype, dive, Bandit; STIG Viewer checklists | Findings F-01 to F-11; 413 CVEs; multiple Open CAT I/II rules | Prioritised by risk score (Section 3.2) |
| 2: Harden & retest | Implemented Section 5; reran every baseline test; updated checklists | Newly introduced issues found and fixed: log files had been made world-writable (`-rwxrw-rw-`) while troubleshooting start-up → restored to owner-only `0640`; Apache on host port 80 blocked Nginx → disabled; CSRF protection blocks scripted logins without a token (expected) → browser login tested over HTTPS; HSTS forced the browser onto HTTPS for `localhost` (confirms HSTS works) | Fixed and retested |
| 3: Automate | Built the Jenkins pipeline (Section 10) to rerun SAST, tests, SCA and DAST on every change | SCA gate failed: Nginx 1.30.6 had 5 Critical CVEs (EPSS up to 46%) with fixes available, whereas our earlier manual triage had planned to accept these as "awaiting upstream patches" | Tested `stable-alpine` (1.30.6) and `mainline-alpine` (1.31.7) unprivileged images (neither was patched); switched to official `nginx:1.30.8-alpine` run as UID 101 |
| 4: Re-assess | Full pipeline rerun; manual retest of Nginx; STIG checklists re-assessed | All 9 pipeline stages pass; Nginx 0 Critical / 0 High; V-279029 changed from Open (risk accepted) to Not a Finding; CI ZAP scan reported 4 Low header advisories | Triaged (Section 6.3) |
| 5: Re-assess | Added browser-isolation and Permissions-Policy headers; POST forms; full pipeline rerun (build #5) | ZAP 0 High / 0 Medium / 0 Low; headers verified; no functional regressions. Full 126-rule STIG re-assessment found unused Nginx content (V-206377/V-206379) and workers re-spawning without secrets | Fixed in cycle 6 |
| 6: Final | Removed sample page, unused dynamic modules and `curl` from the Nginx image; gunicorn `--preload` so Flask exits when secrets are missing; `HOME=/tmp` (build #7) | All 9 stages pass; container exits `Exited (1)` without secrets; removed files confirmed absent; HTTPS 200 / HTTP 301; V-206377 and V-206379 Not a Finding | Final evidence captured |

Cycle 3 is a direct example of why assessment must be iterative: an automated gate overturned a risk-acceptance decision made from earlier manual analysis.

---

## 8. Accepted Risks & Compliance Exceptions

| ID | Item | Why not fully resolved | Compensating controls | Risk (L×I) | Remediation / review |
| :--- | :--- | :--- | :--- | :---: | :--- |
| EXC-01 | Self-signed TLS certificate (Web Server SRG V-206388) | No access to DoD PKI or an enterprise CA in the university lab | TLS 1.2/1.3, NIST AES-GCM suites, HSTS, HTTPS-only; CA key stored offline | 2×3 = 6 | Replace with enterprise PKI/ACME certificate before production |
| EXC-02 | Residual CVEs: Flask image 12 (7 Medium, 4 Low, 1 Negligible), Nginx image 3 (1 Medium, 2 Low) | BusyBox: no fix released. Python 3.13.18: fixes only in Python 3.15/3.16 (major upgrade); CVE-2026-107784 (`tarfile`) affects Windows only and is not exploitable on this Linux image | No Critical/High; low EPSS (≤ 1.2%); BusyBox utilities not used by the running app; non-root, read-only, no package manager, no outbound network | 2×2 = 4 | Rebuild weekly with `--pull`; CI gate blocks any new Critical |
| EXC-03 | Master key resident in process memory (V-206407) | Fernet needs the key in memory to encrypt/decrypt | Key never in code, image, environment or logs; `0400` Docker secret; non-root, capability-dropped container | 3×3 = 9 | Envelope encryption with HSM/KMS (e.g. HashiCorp Vault Transit) |
| EXC-04 | Secrets held in memory are lost on restart | Proof-of-concept scope; persistent encrypted storage not required by the scenario | Re-seeded from `vault_seed.json` at start-up | 2×2 = 4 | Encrypted persistent backend |
| EXC-05 | Logs not forwarded to a separate system; no alert on logging failure, storage capacity or log tampering (V-206366, V-206371, V-206421, V-206424, V-264339, V-264340) | No SIEM in lab scope | Restricted permissions, structured JSON ready for forwarding, Docker log rotation, health check | 2×3 = 6 | Ship logs to central SIEM |
| EXC-06 | Jenkins runs as root with the Docker socket (host-level control) | Required by the lab CI design to build and deploy containers | Not privileged; UI bound to `127.0.0.1` only; agent port unpublished; CLI read-only; Jenkins stopped when not in use; CI uses throwaway secrets | 2×5 = 10 | Rootless Docker, mTLS Docker API, or ephemeral build agents before any shared use |
| EXC-07 | Session and token lifecycle (V-206351, V-206396, V-264337, V-264338, V-264361): Flask sessions are signed client-side cookies, so a copied cookie stays valid until expiry after logout; API tokens have no expiry; sessions not bound to an IP | Flask's built-in session design; static tokens kept the proof-of-concept simple | Cookies HMAC-signed, Secure, HttpOnly, SameSite=Strict, 15-minute lifetime; tokens 256-bit, hashed, revocable by removing the hash | 2×3 = 6 | Server-side session store (Flask-Session + Redis) and short-lived tokens from an identity provider |
| EXC-08 | *Closed in cycle 6:* unused sample page, dynamic modules and `curl` removed from the Nginx image (V-206377, V-206379 now Not a Finding) | N/A | N/A | N/A | Done |
| EXC-09 | No FIPS 140-validated cryptographic module (V-206390 CAT I, V-206391, V-206399 CAT I) | Alpine OpenSSL / Python `cryptography` are not CMVP-validated builds | Only NIST-approved algorithms (TLS 1.2/1.3 AES-GCM, ECDHE P-256/P-384, SHA-2); keys from the OS CSPRNG | 2×3 = 6 | FIPS-validated OpenSSL provider or FIPS base image before any production/DoD use |
| EXC-10 | Single-factor authentication (V-264343, V-264344) | Token authentication only in the proof of concept | 256-bit random tokens, hashed at rest, TLS-only, RBAC, rate limiting and audit logging | 2×3 = 6 | Integrate with an MFA-capable identity provider (OIDC) |
| EXC-11 | HTTP/1.1 still accepted (V-264363); Nginx→Flask hop is plain HTTP | HTTP/1.1 needed by CLI and CI tools (curl, ZAP); backend hop is on an isolated internal Docker network | TLS on all external traffic; HTTP/2 offered; backend network `internal: true` with no published port | 1×3 = 3 | HTTP/2-only listener; TLS between Nginx and Flask |

In STIG Viewer, these items remain Open with the EX reference and justification in *Comments* (not marked Not a Finding).

---

## 9. Evaluation of Outcomes (Before vs After)

### 9.1 Security

| Measure | Before | After | Change |
| :--- | :--- | :--- | :--- |
| Flask image CVEs | 332 (2 Critical, 110 High) | 12 (0 Critical, 0 High) | −96% total, −100% Critical/High |
| Nginx image CVEs | 81 (16 Critical, 55 High) | 3 (0 Critical, 0 High) | −96% total, −100% Critical/High |
| SAST findings (Bandit) | 2 | 0 | −100% |
| DAST alerts (ZAP, High / Medium / Low) | 0 / 3 / 3 | 0 / 0 / 0 | All 6 Medium/Low alerts fixed; only informational notices remain |
| Secrets readable without login | 2 of 2 | 0 | Access control enforced |
| Transport | Plain HTTP | TLS 1.2/1.3, AES-GCM | Encrypted |
| Container user | root (UID 0) | UID 10001 / UID 101 | Least privilege |
| Root filesystem | Writable | Read-only | Immutable runtime |
| Image size (Flask / Nginx) | 134.94 MB / 69.04 MB | 80.47 MB / 77.78 MB | Flask −40%; Nginx +13% (patched packages from `apk upgrade`; size was not the goal; the priority was non-root execution, patched packages and removing the package manager) |

### 9.2 Compliance

| Web Server SRG V4R5 (all 126 rules) | Before (original) | After (final) |
| :--- | :---: | :---: |
| Not a Finding | 0 | 90 |
| Open (risk accepted with justification and fix timeline) | 0 | 19 (EXC-01, 03, 05, 07, 09–11) |
| Open (unmitigated) | 37 | 0 |
| Not Applicable (rule-specific justification) | 38 | 17 |
| Not reviewed | 51 | 0 |

The 17 core rules that were Open in the baseline: 15 Not a Finding, 1 Open – risk accepted (V-206388, self-signed certificate, EXC-01) and 1 Not Applicable (V-206430; its check states it does not apply when the web server provides no PKI-based user authentication; the vault uses tokens, not client certificates).

Every rule in the final checklist carries its own evidence or justification. The 19 accepted Open rules are mostly lab-scope limits rather than defects: no SIEM (6 rules), client-side signed sessions and non-expiring tokens (5), no FIPS-validated crypto module (3, including 2 CAT I), single-factor authentication (2), no HSM (1), HTTP/1.1 still accepted (1) and the self-signed certificate (1).

Evidence: `evidence/stig/baseline_Web_Server_SRG_v4r5.cklb` and `evidence/stig/final_Web_Server_SRG_v4r5.cklb`.

V-279029 was first recorded as *Open (risk accepted)* because the unprivileged Nginx 1.30.6 image carried 5 Critical CVEs; after the CI gate showed patches were available (Section 7, cycle 3) the image was moved to patched Nginx 1.30.8 and the rule re-assessed as Not a Finding. V-206407's in-memory key residency is documented under EXC-03 while the rule itself is met (encrypted storage, key never in code or image).

### 9.3 Functionality

| | Before | After |
| :--- | :--- | :--- |
| Features | 2 (look up, store) | 7 (look up, store, expiry, search, delete, login/logout with roles, health check) |
| Original features retained | N/A | 100% |
| Automated tests | 0 | 17 (run on every build) |

---

## 10. CI/CD Pipeline (Jenkins)

### 10.1 Purpose
Manual testing proves the vault is secure at one moment. The pipeline turns the assessment into an enforced, repeatable control: every change is re-assessed automatically and is deployed only if every gate passes, so the original flaws cannot silently return.

### 10.2 Stages
```text
Prepare → Secrets hygiene → SAST (Bandit) → Tests (pytest) → Build → SCA (Grype) → Deploy → Smoke test → DAST (ZAP)
            (Any failed gate stops the pipeline; nothing after it runs)
```

| Stage | Check | Fails when | Guards |
| :--- | :--- | :--- | :--- |
| Secrets hygiene | No secret/key files tracked by git; no hardcoded keys | Any found | F-02 |
| SAST (Bandit) | Static analysis of `flask_app.py` | Any finding | F-02, F-07 |
| Tests (pytest) | 17 functional + security tests with throwaway secrets (real keys never enter CI) | Any test fails | F-01, F-04, F-05, F-08, F-09 |
| Build | Both images, `--pull` so base-image patches are always picked up; tagged `ci-<build>` | Build error | F-06 |
| SCA (Grype) | CVE scan of both images using a cached vulnerability database | Any Critical CVE not formally accepted in `.grype.yaml` | CVEs |
| Deploy | `docker-compose up` with the scanned images | N/A (only reached if all gates passed) | None |
| Smoke test | Flask healthy; HTTPS works; HTTP returns 301 | Unhealthy or no redirect | F-03 |
| DAST (ZAP baseline) | Passive scan of the live HTTPS site | Advisory (report reviewed manually) | F-08 |

Reports archived per build: `bandit.txt`, `pytest.xml`, `grype-flask.txt`, `grype-nginx.txt`, `zap-baseline.html`.

Gate thresholds: SAST and tests fail on any finding because the current code is clean, so any new finding is a regression. SCA blocks Critical CVEs; Medium/Low are reported and triaged because some fixes are outside the team's control (EXC-02). ZAP baseline is advisory because passive alerts need human judgement.

### 10.3 Evidence

| Test | Result |
| :--- | :--- |
| Bandit on the original code | 2 findings (B105, B104) → pipeline blocked |
| Bandit on the hardened code | 0 findings |
| RBAC deliberately weakened (store opened to readers) | `test_reader_cannot_store` fails → pipeline blocked before deploy |
| Hardened application | 17/17 tests pass |
| Nginx 1.30.6 base image | SCA gate failed on 5 Critical CVEs → upgrade to 1.30.8 enforced |
| Final build (#7, 7 Dec 2026) | All 9 stages pass: Bandit 0 issues (246 lines scanned), pytest 17 passed / 0 failed, Grype Flask 12 (0 Critical/High) and Nginx 3 (0 Critical/High), ZAP 0 High / 0 Medium / 0 Low (reports in `evidence/cycle5/`) |

### 10.4 Jenkins hardening (compared with the lab setup)
`privileged: true` removed; UI bound to `127.0.0.1:8080` only; agent port 50000 not published; Docker CLI mounted read-only; project mounted at the same path inside and outside Jenkins so container volume paths resolve on the host. The remaining Docker-socket risk is accepted as EXC-06.

---

## 11. Repository Layout & How to Run

```text
Application7/
├── docker-compose.yml        # hardened stack
├── flask_dockerfile          # multi-stage python:3.13-alpine, UID 10001, gunicorn
├── nginx_dockerfile          # nginx:1.30.8-alpine, UID 101, apk removed
├── nginx.conf                # TLS 1.2/1.3, NIST suites, headers, rate limit, JSON logs
├── flask_app.py              # vault API, auth, RBAC, CSRF, encryption, audit logging
├── requirements.txt          # pinned dependencies
├── templates/ static/        # role-aware UI, no inline code
├── Jenkinsfile               # DevSecOps pipeline
├── .grype.yaml               # CVE ignore list (formally accepted risks only)
├── ci/jenkins-compose.yml    # Jenkins controller
├── tests/                    # pytest suite
├── evidence/                 # assessment evidence (no secrets or tokens)
│   ├── cycle5/               # Jenkins reports from build #7: bandit.txt, pytest.xml,
│   │                         #   grype-flask.txt, grype-nginx.txt, zap.yaml, zap-baseline.html
│   ├── final/                # Grype JSON scans of the final ci-7 images
│   │                         #   (final_flask.json, final_nginx.json)
│   └── stig/                 # STIG Viewer checklists: baseline_ and final_Web_Server_SRG_v4r5.cklb
├── secrets/  (git-ignored)   # keys, token hashes, seed secrets, TLS cert/key
└── logs/     (git-ignored)   # logs/flask (UID 10001), logs/nginx (UID 101)
```

```bash
# create secrets/ (keys, token hashes, seed, TLS cert) and set ownership as documented, then:
docker-compose up -d --build
# CI:
export PROJECT_DIR=$HOME/Application7 COMPOSE_BIN=$(command -v docker-compose)
docker-compose -f ci/jenkins-compose.yml -p jenkins up -d    # then open http://127.0.0.1:8080 on the VM
```

---

## 12. Presentation Plan, Contributions, Gen-AI Disclosure & References

### 12.1 Presentation plan

| Time | Presenter | Content |
| :--- | :--- | :--- |
| 00:00 – 07:30 | [Oscar Hicks] | Scenario & architecture; methodology & tools; baseline vulnerabilities & risk; compliance assessment; accepted risks |
| 07:30 – 15:00 | [Edward Hunt] | Changes made; live demo (HTTPS/TLS, RBAC, UI, audit log, non-root); iterative retesting incl. CI/CD and the Nginx CVE catch; before/after evaluation |

Live demo includes the CI regression test: reintroduce `app.run(host='0.0.0.0')` → Bandit stage fails and deploy is blocked → revert → green.

### 12.2 Agreed contribution

| Full name | Student number | Agreed contribution |
| :--- | :--- | :---: |
| [Oscar Hicks] | [24010342] | 50% |
| [Edward Hunt] | [23030658] | 50% |

Repository: `https://github.com/<your-username>/<your-repo-name>` (access granted to markers).

### 12.3 Generative AI disclosure
Generative AI was used as an assistance tool for the analysis of data, structuring the README, planning a clear repository layout for GitHub and for creative blocks when working on the weekly lab worksheets as preparation.

### 12.4 References (UWE Harvard)
* Defense Information Systems Agency (DISA) (2024) *Application Security and Development Security Technical Implementation Guide*.
* Defense Information Systems Agency (DISA) (2024) *Web Server Security Requirements Guide, Version 4, Release 5*.