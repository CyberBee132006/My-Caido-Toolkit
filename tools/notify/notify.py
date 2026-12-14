#!/usr/bin/env python3
"""
============================================================================
 notify.py  --  Ping Slack / Discord / Telegram when something interesting fires.
============================================================================

WHY
    Long scans and OOB listeners run unattended. Wire this into them so a
    high-severity finding or an out-of-band callback reaches your phone
    instantly instead of waiting in a log.

USAGE
    # Slack / Discord incoming webhook
    python3 tools/notify/notify.py --webhook "$SLACK_URL" --title "Blind SSRF!" \\
        --text "OOB hit from 1.2.3.4 on 10.0.0.5"
    # Telegram
    python3 tools/notify/notify.py --telegram-token T --telegram-chat C --text "..."
    # From a pipe (e.g. tail -f oob.log | ...):
    echo "callback!" | python3 tools/notify/notify.py --webhook "$URL" --title "OOB"

NOTES
    Slack and Discord both accept a JSON body of {"text": "..."} / {"content": "..."}
    on their incoming-webhook URLs; this sends whichever the URL host expects.
    Put secrets (webhook URLs, tokens) in env vars, never in the repo.
"""
import argparse
import json
import sys
import urllib.request


def post_json(url, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.getcode()


def main():
    ap = argparse.ArgumentParser(description="Send a notification to Slack/Discord/Telegram.")
    ap.add_argument("--webhook", help="Slack or Discord incoming-webhook URL.")
    ap.add_argument("--telegram-token")
    ap.add_argument("--telegram-chat")
    ap.add_argument("--title", default="")
    ap.add_argument("--text", help="Message body (or read from stdin).")
    args = ap.parse_args()

    text = args.text if args.text is not None else sys.stdin.read().strip()
    msg = (f"*{args.title}*\n{text}" if args.title else text)

    sent = False
    if args.webhook:
        host = args.webhook.lower()
        # Discord uses "content"; Slack (and most others) use "text".
        payload = {"content": msg} if "discord" in host else {"text": msg}
        try:
            code = post_json(args.webhook, payload)
            print(f"webhook -> HTTP {code}")
            sent = True
        except Exception as e:
            print(f"webhook failed: {e}", file=sys.stderr)

    if args.telegram_token and args.telegram_chat:
        url = f"https://api.telegram.org/bot{args.telegram_token}/sendMessage"
        try:
            code = post_json(url, {"chat_id": args.telegram_chat, "text": msg,
                                   "parse_mode": "Markdown"})
            print(f"telegram -> HTTP {code}")
            sent = True
        except Exception as e:
            print(f"telegram failed: {e}", file=sys.stderr)

    if not sent:
        sys.exit("Nothing sent — give --webhook or --telegram-token/--telegram-chat.")


if __name__ == "__main__":
    main()
