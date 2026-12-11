# Race conditions (TOCTOU)

Two requests hit a check-then-act window at the same time, so a limit that should apply once applies many times.

## Where to look
- Redeem coupon / gift card / referral **once** → redeem N times.
- Withdraw / transfer money (spend the same balance twice).
- "Only 1 vote / 1 like / 1 follow" limits.
- MFA / OTP / password-reset token brute force (limit lifts a beat late).
- Registering a unique username/email twice.
- Rate limits generally.

## How to prove it
- **Single-packet attack** (HTTP/2): send 20–30 identical requests so they arrive in one TCP packet — removes network jitter. Burp Repeater → "Send group in parallel (single-packet attack)".
- **Last-byte sync** (HTTP/1.1): send all requests withholding the final byte, then release together.
- Tools: Burp Repeater tab groups, **Turbo Intruder** (`race-single-packet-attack.py`), `ffuf`/custom async scripts.

## Signal
You get more successes than the limit allows (e.g. balance goes negative, coupon applied 5×). Compare against a slow sequential baseline.
