# Convert workflows

Convert workflows transform **selected bytes** and output the result. Built-in Convert nodes
already cover Base64/Hex/URL/HTML encode-decode, JWT Decode, and hashing — these custom scripts
add the payload-crafting steps those don't.

## Wiring (same for all)
```
Convert Start  ->  Javascript (paste the file)  ->  Convert End
```
Use from **right-click → Convert**, or chain inside Replay.

| File | Turns input into |
|---|---|
| `jwt-alg-none.js` | A forged JWT with `alg:none` and empty signature (then edit claims) |
| `xss-polyglot.js` | A multi-context XSS polyglot carrying your marker |
| `waf-bypass-encoder.js` | The same payload in URL/double-URL/HTML/unicode/mixed-case forms |

> Tip: chain Convert nodes — e.g. build a payload, then pass it through the built-in **URL
> Encode** node before it goes into a parameter.
