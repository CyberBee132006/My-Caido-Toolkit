# Path Traversal / Local File Inclusion (LFI)

> **Summary:** User input used in a file path lets the attacker escape the intended directory and
> read (or include/execute) arbitrary files. **OWASP:** A01/A03 · **CWE-22 / CWE-98**.

## What it is
When a filename/path comes from the user (`?file=report.pdf`, `?template=home`, `?lang=en`), an
attacker can use `../` sequences to walk up the directory tree and reach files outside the web
root — `/etc/passwd`, source code, config with DB credentials, SSH keys. **LFI** additionally
*includes/executes* the file (common in PHP), which can escalate to RCE.

## How it works (the mechanics)
Vulnerable code: `readFile("/var/www/files/" + input)`. With `input =
../../../../etc/passwd`, the resolved path becomes `/etc/passwd`. Variations defeat naive
filters: double-encoding (`%252e`), nested (`....//`), absolute paths, null bytes (old PHP),
and PHP stream wrappers (`php://filter`, `data://`) for source disclosure or code execution.

## How an attacker thinks
1. "Does any parameter look like a file/path/template/include?"
2. "Can I read a known file?" (`/etc/passwd` on *nix, `win.ini` on Windows.)
3. "Is there a filter?" Try encoded, double-encoded, `....//`, absolute, wrappers.
4. "Can I escalate from read to RCE?" (include a log/`/proc/self/environ` I can poison, or use
   `data://` / `php://input` wrappers.)
5. "What's valuable?" App source → hardcoded secrets → DB access.

## How to find & prove it (every variant)
- **Active:** the *Path Traversal Prober* workflow tries plain/encoded/double/nul/Windows/wrapper
  variants and checks for file signatures (`root:...:0:0:`).
- **Payloads:** `payloads/lfi-traversal/payloads.txt`.
- **Prove it:** show the contents of a system file in the response (`root:x:0:0:` for passwd).
  For source disclosure, use `php://filter/convert.base64-encode/resource=index.php` and decode.
- **Try every bypass** — a WAF that strips one `../` is defeated by `....//` or double-encoding.
- **Escalate to RCE** where possible: log poisoning (inject PHP into User-Agent, then include the
  log), `/proc/self/environ`, or wrapper-based execution — document the path to RCE.

## Impact & escalation
Source-code and credential disclosure, SSH key theft, full config exposure, and (via LFI) remote
code execution and server takeover.

## How to fix it (blue team)
1. **Don't build file paths from user input.** Map user choices to server-side identifiers
   (e.g. `?doc=3` → look up the real filename in a table).
2. If you must take a name, **canonicalize** the resolved path and verify it stays within an
   allowed base directory (`realpath` + prefix check); **allow-list** extensions.
3. **Disable dangerous wrappers**/`allow_url_include` (PHP); never pass user input to `include`.
4. Run with **least privilege** so even a traversal reads little of value.

## References
- OWASP Path Traversal: https://owasp.org/www-community/attacks/Path_Traversal
- PortSwigger file path traversal: https://portswigger.net/web-security/file-path-traversal
- HackTricks LFI/RFI: https://book.hacktricks.xyz/pentesting-web/file-inclusion
