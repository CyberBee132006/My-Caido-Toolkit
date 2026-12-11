# Vulnerable & Outdated Components

> Running libraries, frameworks, servers or dependencies with known CVEs — OWASP A06. Often the easiest critical finding.

## What it is
Modern apps are mostly third-party code. An outdated jQuery, Log4j, Struts, nginx, WordPress plugin or npm package with a public exploit can hand over the whole app regardless of how good your own code is.

## How it works
The attacker fingerprints versions (headers, JS filenames, error pages, `/package.json`, favicon hash, default paths), matches them to CVEs/exploits, and runs the public PoC (e.g. Log4Shell, deserialization RCE, path traversal in a server).

## How an attacker thinks
"What's the stack and exact versions? Any component with a public RCE? Known default creds or paths? A single `X-Powered-By`, a JS bundle name, or a `/CHANGELOG` often reveals the version — then it's CVE lookup and exploit." They also check transitive dependencies and SBOMs.

## How to prove it (every variant)
- Fingerprint server/framework/library versions (headers, static file names, error pages, favicon, well-known paths).
- Map to CVEs; verify exploitability (don't just report version — confirm the vulnerable code path).
- Check client-side libs (Retire.js), dependencies/lockfiles (SBOM), and known default creds.

## How to fix it (blue team)
Maintain an inventory/SBOM; patch on a schedule and for criticals immediately. Use dependency scanning (OWASP Dependency-Check, npm/pip audit, Dependabot). Remove unused components. Virtual-patch at the WAF while patching.

## Test it in this toolkit
Passive: **Technology / Version Disclosure**, **Security Headers Audit**. Pair with external scanners (nuclei, Retire.js) in `RESOURCES.md`.

## References
- OWASP: [Vulnerable Dependency Management](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html) · [Dependency Graph / SBOM](https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html) · [Software Supply Chain](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html)
- AppSecExplained: [Vulnerable components](https://appsecexplained.gitbook.io/appsecexplained/common-vulns/vulnerable-components)
