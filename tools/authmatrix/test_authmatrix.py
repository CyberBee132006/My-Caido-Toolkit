#!/usr/bin/env python3
"""Unit tests for authmatrix's pure comparison engine (no network).

Run:  python3 tools/authmatrix/test_authmatrix.py
These lock in the detection logic so you can refactor the networking without
silently breaking how bypasses are classified.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import authmatrix as am  # noqa: E402

PAGE = "<html><body>Secret admin dashboard. Users: alice, bob, carol.</body></html>"
LOGIN = "<html><body>Please sign in. Username: Password:</body></html>"


def check(name, cond):
    print(("PASS" if cond else "FAIL") + "  " + name)
    return cond


def main():
    ok = True

    # Identical content + 200 for a non-baseline role == ALLOW (suspected bypass).
    v, sim = am.classify(200, PAGE, 200, PAGE)
    ok &= check("identical 200 -> ALLOW", v == "ALLOW" and sim >= 0.95)

    # 403 == DENY (enforced).
    v, _ = am.classify(403, "forbidden", 200, PAGE)
    ok &= check("403 -> DENY", v == "DENY")

    # 302 redirect (to login) == DENY.
    v, _ = am.classify(302, "", 200, PAGE)
    ok &= check("302 -> DENY", v == "DENY")

    # 200 but a login page == DENY, not a bypass.
    v, _ = am.classify(200, LOGIN, 200, PAGE)
    ok &= check("200 login page -> DENY", v == "DENY")

    # 200 with clearly different (own) content == DIFF, not a bypass.
    v, _ = am.classify(200, "<html>Your own empty cart</html>", 200, PAGE)
    ok &= check("200 different content -> DIFF", v == "DIFF")

    # Network error == ERROR.
    v, _ = am.classify(None, "", 200, PAGE)
    ok &= check("None status -> ERROR", v == "ERROR")

    # Dynamic-token scrubbing: same page differing only by CSRF token == similar.
    a = 'x<input name="csrf_token" value="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">y'
    b = 'x<input name="csrf_token" value="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">y'
    ok &= check("csrf scrub -> high similarity", am.similarity(a, b) >= 0.95)

    # is_suspected_bypass only fires for non-baseline ALLOW.
    ok &= check("baseline ALLOW is not a bypass",
                not am.is_suspected_bypass("admin", "ALLOW", "admin"))
    ok &= check("user ALLOW is a bypass",
                am.is_suspected_bypass("user", "ALLOW", "admin"))
    ok &= check("user DENY is not a bypass",
                not am.is_suspected_bypass("user", "DENY", "admin"))

    # apply_identity: strip_auth removes cookie; headers override.
    h = am.apply_identity({"Cookie": "a=1", "X": "y"}, {"strip_auth": True})
    ok &= check("strip_auth removes Cookie", "Cookie" not in h and h.get("X") == "y")
    h = am.apply_identity({"Cookie": "a=1"}, {"headers": {"Cookie": "b=2"}})
    ok &= check("headers override Cookie", h["Cookie"] == "b=2")

    print("\n" + ("ALL PASSED" if ok else "SOME FAILED"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
