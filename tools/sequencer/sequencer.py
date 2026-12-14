#!/usr/bin/env python3
# =============================================================================
#  sequencer.py — token randomness / entropy analysis (Burp Sequencer, free)
# -----------------------------------------------------------------------------
#  Answers: "is this session token / password-reset token / CSRF token actually
#  random, or can an attacker predict it?" Weak tokens = account takeover.
#
#  Feed it a list of tokens (one per line) that you captured — e.g. hit a login
#  or "forgot password" endpoint N times and collect the Set-Cookie / reset
#  token each time — and it reports:
#     • Shannon entropy per character position (bits)
#     • total estimated entropy (bits) and effective key-space
#     • character-set size and alphabet actually used
#     • per-position fixed vs varying (spots counters / timestamps / prefixes)
#     • a verdict (STRONG ≥128 bits · OK ≥64 · WEAK ≥32 · CRITICAL <32)
#
#  USAGE
#    python3 sequencer.py tokens.txt
#    some_command_that_prints_one_token | python3 sequencer.py -     # stdin
#    python3 sequencer.py tokens.txt --json
#
#  COLLECTING TOKENS (examples)
#    for i in $(seq 1 200); do
#      curl -s -i https://target/login -d 'u=x&p=y' \
#        | grep -i '^set-cookie: session=' | sed 's/.*session=\([^;]*\).*/\1/'
#    done > tokens.txt
#
#  NOTE: statistical entropy is an UPPER bound on quality — it catches obvious
#  weakness (counters, timestamps, short alphabets) but cannot prove a token is
#  cryptographically secure. Collect ≥100 samples for a meaningful read.
#
#  ⚠️  AUTHORIZED TARGETS ONLY when collecting tokens from a live app.
# =============================================================================
import sys, math, json, collections


def shannon(freq, total):
    """Shannon entropy (bits) of a frequency table over `total` samples."""
    h = 0.0
    for c in freq.values():
        if c:
            p = c / total
            h -= p * math.log2(p)
    return h


def analyze(tokens):
    tokens = [t for t in tokens if t]
    n = len(tokens)
    if n < 2:
        sys.exit("error: need at least 2 tokens (ideally 100+).")

    lengths = collections.Counter(len(t) for t in tokens)
    maxlen = max(lengths)
    minlen = min(lengths)

    # overall alphabet
    alphabet = set("".join(tokens))

    # per-position entropy (only over tokens long enough at that position)
    per_pos = []
    total_pos_entropy = 0.0
    fixed_positions = 0
    for i in range(maxlen):
        col = [t[i] for t in tokens if len(t) > i]
        freq = collections.Counter(col)
        h = shannon(freq, len(col))
        total_pos_entropy += h
        if len(freq) == 1:
            fixed_positions += 1
        per_pos.append({"pos": i, "entropy_bits": round(h, 3),
                        "distinct_chars": len(freq),
                        "fixed": len(freq) == 1,
                        "value_if_fixed": col[0] if len(freq) == 1 else None})

    # whole-token entropy (treat each token as a sample)
    tok_freq = collections.Counter(tokens)
    token_entropy = shannon(tok_freq, n)
    duplicates = n - len(tok_freq)

    # theoretical max for the observed alphabet & length
    charset = len(alphabet)
    theo_max = maxlen * math.log2(charset) if charset > 1 else 0.0

    bits = total_pos_entropy
    if bits >= 128:
        verdict = "STRONG"
    elif bits >= 64:
        verdict = "OK"
    elif bits >= 32:
        verdict = "WEAK"
    else:
        verdict = "CRITICAL"

    return {
        "samples": n,
        "length": {"min": minlen, "max": maxlen,
                   "constant": len(lengths) == 1},
        "alphabet_size": charset,
        "alphabet_sample": "".join(sorted(alphabet))[:80],
        "duplicates": duplicates,
        "fixed_positions": fixed_positions,
        "entropy_bits_total": round(bits, 2),
        "entropy_bits_theoretical_max": round(theo_max, 2),
        "entropy_ratio": round(bits / theo_max, 3) if theo_max else 0,
        "token_level_entropy_bits": round(token_entropy, 2),
        "verdict": verdict,
        "per_position": per_pos,
    }


def report(r):
    print("=" * 70)
    print(f"  TOKEN ENTROPY REPORT    samples={r['samples']}    verdict: {r['verdict']}")
    print("=" * 70)
    print(f"  length           : {r['length']['min']}–{r['length']['max']} "
          f"({'constant' if r['length']['constant'] else 'VARIES'})")
    print(f"  alphabet         : {r['alphabet_size']} chars  [{r['alphabet_sample']}]")
    print(f"  duplicate tokens : {r['duplicates']}"
          + ("   <-- repeats = predictable!" if r['duplicates'] else ""))
    print(f"  fixed positions  : {r['fixed_positions']}"
          + ("   (prefix/suffix/counter — low entropy)" if r['fixed_positions'] else ""))
    print(f"  total entropy    : {r['entropy_bits_total']} bits "
          f"(max possible {r['entropy_bits_theoretical_max']}, "
          f"ratio {r['entropy_ratio']})")
    print(f"  token-level ent. : {r['token_level_entropy_bits']} bits")
    print("-" * 70)
    print("  per-position entropy (bits) — low/fixed columns are the weak spots:")
    bars = ""
    for p in r["per_position"]:
        h = p["entropy_bits"]
        mark = "." if p["fixed"] else ("#" if h > 4 else ("+" if h > 2 else "-"))
        bars += mark
    print("    " + bars)
    print("    legend: '.'=fixed  '-'=low(<2b)  '+'=mid(2-4b)  '#'=high(>4b)")
    print("-" * 70)
    tips = {
        "CRITICAL": "Token is predictable. Likely a counter/timestamp or tiny alphabet. "
                    "Report as weak session/token generation (CWE-331/330).",
        "WEAK": "Below 64 bits — brute-forceable for a motivated attacker. Flag it.",
        "OK": "Acceptable but not strong. Note if it guards high-value actions.",
        "STRONG": "Looks random at this sample size. Not a proof of CSPRNG use.",
    }
    print("  " + tips[r["verdict"]])
    print("=" * 70)


def main():
    args = sys.argv[1:]
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    if not args:
        sys.exit("usage: sequencer.py <tokens.txt | ->  [--json]")
    src = args[0]
    if src == "-":
        tokens = [ln.strip() for ln in sys.stdin]
    else:
        with open(src, encoding="utf-8", errors="replace") as f:
            tokens = [ln.strip() for ln in f]
    r = analyze(tokens)
    if as_json:
        print(json.dumps(r, indent=2))
    else:
        report(r)


if __name__ == "__main__":
    main()
