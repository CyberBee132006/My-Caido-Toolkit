# Insecure Deserialization

> **Summary:** The app turns attacker-controlled bytes back into live objects. By crafting the serialized data (a "gadget chain"), an attacker can trigger code execution, auth bypass, or DoS. **OWASP:** A08 Software & Data Integrity · **CWE-502**.

## What it is
Serialization turns an object into bytes (to store in a cookie, cache, or message queue); deserialization rebuilds it. If the app deserializes data a user can change, the user controls what objects get created and which of their methods run during reconstruction.

## How it works (the mechanics)
Languages run "magic" methods while rebuilding objects (`readObject` in Java, `__wakeup`/`__destruct` in PHP, `__reduce__` in Python pickle). An attacker chains existing classes already on the classpath whose magic methods do dangerous things (run a command, write a file). The attacker never writes new code on the server — they reuse what's there. That reused sequence is a **gadget chain**.

## How an attacker thinks
"Where does the app accept a blob it clearly didn't just generate fresh? A long base64 cookie, a `ViewState`, a message on a queue, an uploaded `.phar`. What language is it? What libraries are loaded? Which known gadget chain fits?"

## How to find & prove it
1. **Spot the format** (see [deserialization payloads](../payloads/deserialization/payloads.txt)): Java `rO0AB`/`aced0005`, PHP `O:4:"User"`, Python pickle `gAN`/`gASV`, .NET `AAEAAAD/////`, Ruby `\x04\x08`.
2. **Confirm it deserializes** — flip a byte and watch for a deserialization-specific error/stack trace.
3. **Build a chain with the right tool:** `ysoserial` (Java), `ysoserial.net` (.NET), `phpggc` (PHP), pickle for Python.
4. **Prove safely** — use a sleep/DNS/HTTP-callback gadget (out-of-band) before any real command, so you demonstrate execution without damage.

## Impact & escalation
Usually **remote code execution** — full server compromise. Even without RCE: authentication bypass (forge a trusted object), privilege escalation, or DoS.

## How to fix it (blue team)
- **Don't deserialize untrusted data.** Prefer plain data formats (JSON/Protobuf) with explicit schemas, not native object serialization.
- If you must: sign the blob (HMAC) and verify before deserializing; use allow-lists of permitted classes (`ObjectInputFilter` in Java, `__reduce__` restrictions, `unserialize($x,['allowed_classes'=>[...]])` in PHP).
- Keep libraries patched (gadget chains come from dependencies); run with least privilege.

## References
- OWASP Deserialization Cheat Sheet · PortSwigger "Insecure deserialization" · ysoserial / phpggc READMEs.
