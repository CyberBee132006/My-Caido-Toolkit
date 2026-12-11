/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Sensitive File / Directory Listing Exposure
 * ============================================================================
 *  WHAT IT DOES
 *    Detects responses that look like exposed sensitive files or directory
 *    listings as you browse/crawl: .git/config, .env files, backups, source,
 *    and auto-indexed directories. These leak source, credentials and structure.
 *
 *    This fires on NATURAL traffic (e.g. when your crawler or content-discovery
 *    tool proxies through Caido and hits such a path).
 *
 *  WIRING
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 *
 *  @param {HttpInput} input
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;

  const bodyToString = (body) => {
    if (!body) return "";
    try { if (typeof body.toText === "function") return body.toText(); } catch (e) {}
    try { if (typeof body.toRaw === "function") return sdk.asString(body.toRaw()); } catch (e) {}
    try { return sdk.asString(body); } catch (e) {}
    return String(body);
  };

  const code = response.getCode();
  if (code < 200 || code >= 300) return; // only successful retrievals matter

  const path = (request.getPath() || "").toLowerCase();
  const body = bodyToString(response.getBody());

  const findings = [];

  // Path-based signals (the URL itself is sensitive).
  const sensitivePaths = [
    [/\/\.git\/(config|head|index)/, "Exposed .git repository metadata (source may be dumpable)"],
    [/\/\.env\b/, "Exposed .env file (often contains credentials)"],
    [/\/\.(svn|hg|bzr)\//, "Exposed VCS metadata directory"],
    [/\/(config|configuration|settings)\.(php|yml|yaml|json|xml|ini)\.?(bak|old|save|swp|~)?$/, "Exposed config file"],
    [/\.(bak|old|save|swp|orig|tmp|~|zip|tar\.gz|tgz|sql|sql\.gz|dump)$/, "Exposed backup/dump file"],
    [/\/(wp-config\.php|web\.config|\.htpasswd|\.aws\/credentials|id_rsa)$/, "Exposed secret file"],
    [/\/(phpinfo\.php|info\.php|server-status|server-info)$/, "Exposed server info endpoint"],
  ];
  for (const [re, label] of sensitivePaths) if (re.test(path)) findings.push(label);

  // Content-based signals.
  if (/\[core\]|repositoryformatversion\s*=/.test(body)) findings.push("Body looks like a Git config file");
  if (/<title>Index of \/|Directory listing for /i.test(body)) findings.push("Directory listing / auto-index enabled");
  if (/^\s*[A-Z0-9_]+\s*=\s*.+$/m.test(body) && /\/\.env\b/.test(path)) findings.push(".env-style KEY=VALUE pairs served");

  if (!findings.length) return;
  const unique = [...new Set(findings)];
  sdk.console.log(`[Sensitive File] ${path} -> ${unique.join("; ")}`);

  await sdk.findings.create({
    title: `Sensitive file / listing exposed (${unique.length})`,
    description:
      `${request.getMethod()} ${request.getPath()} on ${request.getHost()} returned ${code} and matched:\n` +
      `  - ${unique.join("\n  - ")}\n\n` +
      `Fix: block dotfiles/backups at the web server, disable directory auto-indexing, and keep ` +
      `VCS/backup artifacts out of the web root.`,
    reporter: "Passive: Sensitive File Exposure",
    request: request,
  });
}
