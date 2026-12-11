# Race Conditions (TOCTOU)

> **Summary:** Two requests hit a "check then act" window simultaneously, so a limit that should apply once applies many times — redeeming a coupon N times, spending the same balance twice, brute-forcing an OTP. **CWE-362**.

## What it is
Between the moment the app **checks** a condition (balance ≥ price, coupon unused) and the moment it **acts** (deduct, mark used), a concurrent request slips through the same check. Time-Of-Check to Time-Of-Use.

## How it works (the mechanics)
Most checks aren't atomic with the action. Fire many identical requests close enough together that they all pass the check before any of them commits the side effect. Network jitter normally hides the window; modern techniques remove the jitter so requests land together.

## How an attacker thinks
"What is supposed to happen exactly once? Redeem, withdraw, vote, register this email, submit this OTP. What if I do it 30 times at once?"

## How to find & prove it
- Targets and technique in [race-condition methodology](../payloads/race-condition/methodology.md).
- **Single-packet attack** (HTTP/2): Burp Repeater → group → "Send in parallel", or **Turbo Intruder** `race-single-packet-attack.py`.
- **Last-byte sync** (HTTP/1.1): withhold the final byte of each request, release together.
- Signal: more successes than allowed (coupon applied 5×, balance negative) vs. a slow sequential baseline.

## Impact & escalation
Financial loss (double-spend, infinite coupons), limit bypass (votes/likes), MFA/OTP/reset brute force, duplicate-account creation.

## How to fix it (blue team)
- Make check-and-act **atomic**: DB transactions with proper isolation, `SELECT ... FOR UPDATE`, unique constraints, atomic counters/compare-and-swap.
- Idempotency keys for sensitive operations; server-side locks per user/resource.
- Rate-limit, but don't rely on it as the only control.

## References
- PortSwigger "Race conditions" (single-packet attack research) · OWASP WSTG race conditions.
