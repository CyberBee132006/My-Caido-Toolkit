/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Error / Stack-Trace Signature Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Scans response bodies for tell-tale error signatures: SQL errors (a strong
 *    SQLi signal), language/framework stack traces, and debug output. These
 *    leak internal details and often mark an injectable or misconfigured endpoint.
 *
 *  WHY IT MATTERS
 *    A database error echoed back to the user is frequently the first evidence of
 *    SQL injection. Stack traces reveal versions, paths and logic (info disclosure,
 *    OWASP "Security Misconfiguration").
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

  const body = bodyToString(response.getBody());
  if (!body) return;

  // Each signature: a regex + the category it indicates.
  const signatures = [
    // --- SQL errors (strong SQLi signal) ---
    [/SQL syntax.*MySQL|valid MySQL result|MySqlClient\./i, "MySQL error (possible SQLi)"],
    [/PostgreSQL.*ERROR|pg_query\(\)|pg_exec\(\)/i, "PostgreSQL error (possible SQLi)"],
    [/Microsoft SQL Server|Unclosed quotation mark after the character string|ODBC SQL Server Driver/i, "MSSQL error (possible SQLi)"],
    [/ORA-\d{5}|Oracle error|quoted string not properly terminated/i, "Oracle error (possible SQLi)"],
    [/SQLite\/JDBCDriver|SQLite error|sqlite3\.OperationalError/i, "SQLite error (possible SQLi)"],
    [/com\.mysql\.jdbc|org\.postgresql\.util\.PSQLException/i, "JDBC SQL error (possible SQLi)"],
    // --- Framework / language stack traces ---
    [/java\.lang\.[A-Za-z.]+Exception|at [a-z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)/, "Java stack trace"],
    [/Traceback \(most recent call last\)|File &quot;.*&quot;, line \d+|File ".*", line \d+/, "Python traceback"],
    [/<b>(Warning|Fatal error|Parse error|Notice)<\/b>:|on line <b>\d+/i, "PHP error/warning"],
    [/System\.NullReferenceException|at [A-Za-z0-9_.]+\.[A-Za-z0-9_]+\(.*\) in .*:line \d+/, ".NET stack trace"],
    [/Microsoft OLE DB Provider|ASP\.NET is configured to show verbose error messages/i, "ASP/.NET verbose error"],
    [/RubyGems|\.rb:\d+:in `|ActionController|ActiveRecord::/i, "Ruby/Rails error"],
    [/Error: Cannot find module|at Object\.<anonymous> \(.*\.js:\d+:\d+\)/, "Node.js stack trace"],
  ];

  const hits = [];
  for (const [re, label] of signatures) if (re.test(body)) hits.push(label);

  if (hits.length === 0) return;
  const unique = [...new Set(hits)];
  const sqliLikely = unique.some((h) => /SQLi/.test(h));

  sdk.console.log(`[Error Sig] ${request.getPath()} -> ${unique.join("; ")}`);

  await sdk.findings.create({
    title: sqliLikely ? "Database error leaked (possible SQL injection)" : "Verbose error / stack trace leaked",
    description:
      `The response for ${request.getMethod()} ${request.getPath()} on ${request.getHost()} ` +
      `contained error signatures:\n  - ${unique.join("\n  - ")}\n\n` +
      (sqliLikely
        ? `A raw database error strongly suggests SQL injection. Confirm with the Active ` +
          `"SQLi Prober" workflow and payloads/sqli/. `
        : `Verbose errors disclose internals (versions, paths, logic). `) +
      `Fix: return generic error pages, disable debug mode in production, log details server-side only.`,
    reporter: "Passive: Error Signature Detector",
    request: request,
  });
}
