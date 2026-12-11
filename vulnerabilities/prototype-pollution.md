# Prototype Pollution (JavaScript)

> **Summary:** An attacker injects properties into `Object.prototype`, so every object in the app suddenly inherits attacker-controlled values — leading to auth bypass, XSS, or RCE depending on the "gadget" that reads them. **CWE-1321**.

## What it is
JavaScript objects inherit from `Object.prototype`. If code merges attacker input into an object using keys like `__proto__`, `constructor`, or `prototype` without guarding them, the attacker writes onto the shared prototype — affecting the whole application.

## How it works (the mechanics)
Unsafe recursive merge/clone/`set` (classic in older `lodash.merge`, `$.extend(true,...)`, query-string parsers) copies a key named `__proto__`. After `obj.__proto__.isAdmin = true`, a brand-new `{}` has `isAdmin === true`. The damage depends on a **gadget** — code that later reads a polluted property (a template option, a config flag, a spawn option).

## How an attacker thinks
"Does any sink deep-merge my JSON or parse my query string into an object? Can I set `__proto__.x`? What does the app read from objects that I could now control — a role flag, a template engine option, child_process options?"

## How to find & prove it
- Vectors in [prototype-pollution payloads](../payloads/prototype-pollution/payloads.txt): URL `?__proto__[x]=y`, JSON `{"__proto__":{"isAdmin":true}}`, `constructor.prototype` variants.
- **Client-side:** pollute, then check `({}).x` in console, or use Burp **DOM Invader** prototype-pollution mode.
- **Server-side (Node):** send the JSON body, then observe a reflected/behavioural change (e.g. a response field flips, or a template renders attacker HTML).

## Impact & escalation
Authentication/authorization bypass (polluted `isAdmin`/`role`), DOM XSS (polluted sink), and in Node, **RCE** via gadgets in template engines or `child_process` options.

## How to fix it (blue team)
- Reject or strip `__proto__`, `constructor`, `prototype` keys in merges/parsers; use `Object.create(null)` for maps, or a `Map`.
- Use `Object.freeze(Object.prototype)` where feasible; prefer libraries patched against pollution; validate input against a schema.

## References
- PortSwigger "Prototype pollution" (client & server labs) · Snyk research · OWASP.
