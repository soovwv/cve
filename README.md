# cve

Write-ups and advisories for vulnerabilities I reported.

## Advisories

| Identifier | CVSS | Product | Issue | Write-up |
|---|---:|---|---|---|
| [CVE-2026-49348](https://www.cve.org/CVERecord?id=CVE-2026-49348) | 9.1 | Portainer | Blank EdgeID accepted, allowing unauthenticated agent impersonation ([advisory](https://github.com/portainer/portainer/security/advisories/GHSA-8567-mhj7-v28r)) |  |
| [CVE-2026-119978](https://www.cve.org/CVERecord?id=CVE-2026-119978) | 9.0 | Flowise | Custom Function dependency allowlist still reaches host code execution after the fix for CVE-2026-73483 | [write-up](CVE-2026-119978.md) |
| [CVE-2026-155809](https://www.cve.org/CVERecord?id=CVE-2026-155809) | 8.7 | qcadoo MES | Missing authorization on the plugin installer ([advisory](https://www.vulncheck.com/advisories/qcadoo-mes-before-3.2.3-missing-authorization-via-plugin-installer)) |  |
| [CVE-2026-155808](https://www.cve.org/CVERecord?id=CVE-2026-155808) | 8.7 | qcadoo MES | Missing authorization on the report development console ([advisory](https://www.vulncheck.com/advisories/qcadoo-mes-before-3.2.3-missing-authorization-via-report-development-console)) |  |
| [CVE-2026-141323](https://www.cve.org/CVERecord?id=CVE-2026-141323) | 6.9 | better-auth | Phone-number verification identifier stored unprefixed | [write-up](research/better-auth-phone-number-verification-identifier.md) |
| [CVE-2026-127214](https://www.cve.org/CVERecord?id=CVE-2026-127214) | 6.3 | Flowise | Custom Function SSRF protection skipped by loading axios/node-fetch through a file path inside the package | [write-up](research/flowise-ssrf-bypass-via-subpath-import.md) |
| [CVE-2026-155807](https://www.cve.org/CVERecord?id=CVE-2026-155807) | 5.1 | qcadoo MES | Reflected XSS on the login and password change pages ([advisory](https://www.vulncheck.com/advisories/qcadoo-mes-before-3.2.3-reflected-xss-via-login-and-password-change-pages)) |  |

CVSS v4.0 base scores as published by the assigning CNA or the vendor advisory.

My Portainer advisory `GHSA-975c-qff4-74x2` was closed and the issue published
in the merged record above.

These were published by the vendors. I have not requested a CVE record for them.

| Identifier | Product | Issue |
|---|---|---|
| [GHSA-q48q-3338-9mwh](https://github.com/yamcs/yamcs/security/advisories/GHSA-q48q-3338-9mwh) | yamcs | RCE via unescaped column names in StreamSQL code generation |
| [GHSA-ppr9-xgww-564p](https://github.com/yamcs/yamcs/security/advisories/GHSA-ppr9-xgww-564p) | yamcs | Notification endpoints expose timeline data to authenticated users |
| [GHSA-473g-cvf6-mfxj](https://github.com/intlify/vue-i18n/security/advisories/GHSA-473g-cvf6-mfxj) | vue-i18n | DOM XSS via `javascript:` URLs in SVG links |

Dify: [missing role check on agent configuration](research/dify-agent-config-missing-role-check.md).
Reported, no advisory published.

Reports are local static analysis of public source, reproduced locally against
environments I set up myself. No third-party deployment was contacted.

Full reproduction harnesses and evidence are not published here. Maintainers,
defenders and CNAs can have the full material on request.
