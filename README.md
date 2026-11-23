# cve

Write-ups and advisories for vulnerabilities I reported.

| Identifier | Product | Issue |
|---|---|---|
| [CVE-2026-119978](CVE-2026-119978.md) | Flowise ≤ 3.1.4 | Custom Function dependency allowlist still reaches host code execution after the fix for CVE-2026-73483 |
| [CVE-2026-127214](CVE-2026-127214.md) | Flowise ≤ 3.1.4 | Custom Function SSRF protection skipped by loading axios/node-fetch through a file path inside the package |
| [GHSA-q48q-3338-9mwh](https://github.com/yamcs/yamcs/security/advisories/GHSA-q48q-3338-9mwh) | yamcs | RCE via unescaped column names in StreamSQL code generation |
| [GHSA-ppr9-xgww-564p](https://github.com/yamcs/yamcs/security/advisories/GHSA-ppr9-xgww-564p) | yamcs | Notification endpoints expose timeline data to authenticated users |
| [GHSA-473g-cvf6-mfxj](https://github.com/intlify/vue-i18n/security/advisories/GHSA-473g-cvf6-mfxj) | vue-i18n | DOM XSS via `javascript:` URLs in SVG links |

Reports are local static analysis of public source, reproduced locally against
environments I set up myself. No third-party deployment was contacted.

Full reproduction harnesses and evidence are not published here. Maintainers,
defenders and CNAs can have the full material on request.
