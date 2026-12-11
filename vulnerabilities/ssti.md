# Server-Side Template Injection (SSTI)

> **Summary:** User input is embedded into a server-side template that is then evaluated, letting
> the attacker run template expressions — and usually escalate to **RCE**. **OWASP:** A03 ·
> **CWE-1336 / CWE-94**.

## What it is
Template engines (Jinja2, Twig, Freemarker, Velocity, ERB, Smarty, Thymeleaf) turn templates
with placeholders into HTML. If user input is placed into the *template source* (not just passed
as data), the attacker's input is evaluated as template code — which almost always reaches the
underlying language and RCE.

## How it works (the mechanics)
Vulnerable: `render_template_string("Hello " + name)` instead of `render(template, name=name)`.
Inject `{{7*7}}` → if the response contains `49`, the server evaluated it. From there, template
engines expose objects that reach OS commands (`os.popen`, `Runtime.exec`, `` `id` ``).

## How an attacker thinks
1. "Is my input rendered by a template?" (greetings, email templates, name/profile fields,
   error messages, PDF/report generators.)
2. "Does a math expression evaluate?" Inject the detection polyglot; `{{7*7}}` → 49.
3. "Which engine?" `{{7*'7'}}` = `7777777` (Jinja2) vs `49` (Twig) fingerprints it.
4. "Escalate to RCE" using the engine-specific object chain.

## How to find & prove it (every variant)
- **Active:** the *SSTI Prober* workflow injects a rare-product math payload (`{{1733*1861}}` →
  `3225113`) across template syntaxes and confirms evaluation.
- **Payloads:** `payloads/ssti/payloads.txt` (detection + per-engine RCE).
- **Prove it:** show the evaluated math in the response (that alone is the vuln). Then fingerprint
  the engine and demonstrate code execution with the engine's RCE payload (e.g. Jinja2
  `{{cycler.__init__.__globals__.os.popen('id').read()}}`).
- **Automate:** `tplmap -u 'http://host/?q=*'` identifies the engine and exploits it.
- Test every template syntax (`{{ }}`, `${ }`, `<%= %>`, `#{ }`); the right one depends on the
  stack.

## Impact & escalation
Almost always remote code execution and full server compromise; at minimum, information
disclosure (config, secrets) through template object access.

## How to fix it (blue team)
1. **Never concatenate user input into template source.** Pass it as **data/context variables**:
   `render(template, name=name)`, not `render(template_string("Hi " + name))`.
2. Prefer **logic-less templates** (Mustache) for user-influenced content.
3. If dynamic templates are unavoidable, run them in a **sandbox** and still never from untrusted
   input.
4. Keep the engine updated (sandbox escapes get patched).

## References
- PortSwigger SSTI labs: https://portswigger.net/web-security/server-side-template-injection
- OWASP / HackTricks SSTI: https://book.hacktricks.xyz/pentesting-web/ssti-server-side-template-injection
