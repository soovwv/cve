# cve

Selected vulnerabilities I’ve reported, with links to public advisories and write-ups.  
⛏️⛏️⛏️ 💎✨🌟

## Advisories

| Identifier | CVSS | Product | Issue | Write-up |
|---|---:|---|---|---|
| [CVE-2026-49348](https://www.cve.org/CVERecord?id=CVE-2026-49348) | 9.1 | Portainer | Blank EdgeID allows unauthenticated Edge Agent impersonation ([advisory](https://github.com/portainer/portainer/security/advisories/GHSA-8567-mhj7-v28r)) | |
| [CVE-2026-119978](https://www.cve.org/CVERecord?id=CVE-2026-119978) | 9.0 | Flowise | Custom Function sandbox escape lets signed-in users run host commands when built-in dependencies are enabled | [write-up](CVE-2026-119978.md) |
| [CVE-2026-148632](https://www.cve.org/CVERecord?id=CVE-2026-148632) | 8.7 | qcadoo MES | Static resource path traversal lets unauthenticated users read classpath files, including password hashes ([advisory](https://cert.pl/en/posts/2026/12/CVE-2026-141174/)) | |
| [CVE-2026-155809](https://www.cve.org/CVERecord?id=CVE-2026-155809) | 8.7 | qcadoo MES | Missing plugin installer authorization lets non-admin users execute arbitrary server-side code ([advisory](https://www.vulncheck.com/advisories/qcadoo-mes-before-3.2.3-missing-authorization-via-plugin-installer)) | |
| [CVE-2026-155808](https://www.cve.org/CVERecord?id=CVE-2026-155808) | 8.7 | qcadoo MES | Missing report console authorization lets non-admin users execute server-side code or read password hashes ([advisory](https://www.vulncheck.com/advisories/qcadoo-mes-before-3.2.3-missing-authorization-via-report-development-console)) | |
| [CVE-2026-141323](https://www.cve.org/CVERecord?id=CVE-2026-141323) | 6.9 | better-auth | Phone verification bypass allows SMS-free signup when phone-based signup is enabled | [write-up](research/better-auth-phone-number-verification-identifier.md) |
| [CVE-2026-127214](https://www.cve.org/CVERecord?id=CVE-2026-127214) | 6.3 | Flowise | Custom Function SSRF bypass exposes internal services and cloud metadata | [write-up](research/flowise-ssrf-bypass-via-subpath-import.md) |
| [CVE-2026-155807](https://www.cve.org/CVERecord?id=CVE-2026-155807) | 5.1 | qcadoo MES | Reflected XSS on login and password change pages can run scripts in a signed-in user's session ([advisory](https://www.vulncheck.com/advisories/qcadoo-mes-before-3.2.3-reflected-xss-via-login-and-password-change-pages)) | |

(CVSS v4.0 base scores as published by the assigning CNA or the vendor advisory.)  
<br>

| Identifier | Product | Issue |
|---|---|---|
| [GHSA-q48q-3338-9mwh](https://github.com/yamcs/yamcs/security/advisories/GHSA-q48q-3338-9mwh) | yamcs | StreamSQL code injection lets users with `ControlArchiving` execute code on the Yamcs host |
| [GHSA-ppr9-xgww-564p](https://github.com/yamcs/yamcs/security/advisories/GHSA-ppr9-xgww-564p) | yamcs | Missing notification authorization exposes timeline activity to any signed-in user |
| [GHSA-473g-cvf6-mfxj](https://github.com/intlify/vue-i18n/security/advisories/GHSA-473g-cvf6-mfxj) | vue-i18n | SVG links bypass translation sanitization and allow DOM XSS |

🌱🌿🍀🌱🌿🌼🌱🌿🍀🌱🌿🌸🌱🌿🍀🌱🌿🌼🌱🌿🍀🌱🌿
