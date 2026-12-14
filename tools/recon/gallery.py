#!/usr/bin/env python3
# =============================================================================
#  gallery.py — turn gowitness screenshots into a browsable gallery
# -----------------------------------------------------------------------------
#  gowitness (recon phase 3) drops one PNG per live host. Eyeballing a folder of
#  200 PNGs is painful, so this builds two things from that folder:
#
#     1. screenshots-gallery.html  — a SELF-CONTAINED page (thumbnails embedded
#        as base64) you can open offline: a searchable grid of host → shot,
#        click any shot to open the host. This is the reliable "see every
#        screenshot at once" view.
#
#     2. screenshots-manifest.json — [{host, file, url}] that the BugHunter
#        Caido plugin's "Screenshots" tab loads (serve the folder on localhost),
#        so the gallery shows up INSIDE Caido too.
#
#  USAGE
#    python3 gallery.py <screenshots-dir> [-o out-dir]
#    python3 gallery.py recon-target.com-20260101/screenshots
#
#  Then, to view inside Caido, serve the folder and point the plugin at it:
#    cd <screenshots-dir> && python3 -m http.server 8899
#    (BugHunter → Screenshots tab → http://127.0.0.1:8899/screenshots-manifest.json)
#
#  Host names are inferred from gowitness filenames (which encode the URL).
# =============================================================================
import sys, os, re, json, base64, argparse, html


def host_from_name(fname):
    """gowitness names look like https-example.com.png / example.com-443.png."""
    n = re.sub(r"\.(png|jpg|jpeg)$", "", fname, flags=re.I)
    n = n.replace("https-", "https://").replace("http-", "http://")
    # collapse the common gowitness separators back toward a URL/host
    return n


def main():
    ap = argparse.ArgumentParser(description="gowitness screenshots → gallery")
    ap.add_argument("dir", help="folder of gowitness PNG/JPG screenshots")
    ap.add_argument("-o", "--out", help="output dir (default: the screenshots dir)")
    args = ap.parse_args()

    src = args.dir
    if not os.path.isdir(src):
        sys.exit(f"error: not a directory: {src}")
    out = args.out or src
    os.makedirs(out, exist_ok=True)

    shots = sorted(f for f in os.listdir(src)
                   if f.lower().endswith((".png", ".jpg", ".jpeg")))
    if not shots:
        sys.exit(f"error: no screenshots (.png/.jpg) found in {src}")

    manifest, cards = [], []
    for f in shots:
        host = host_from_name(f)
        manifest.append({"host": host, "file": f, "url": host})
        path = os.path.join(src, f)
        try:
            with open(path, "rb") as fh:
                b64 = base64.b64encode(fh.read()).decode()
            mime = "image/png" if f.lower().endswith(".png") else "image/jpeg"
            img = f"data:{mime};base64,{b64}"
        except Exception:
            img = ""
        h = html.escape(host)
        cards.append(
            f'<a class="card" href="{h}" target="_blank" data-host="{h.lower()}">'
            f'<img loading="lazy" src="{img}" alt="{h}">'
            f'<div class="cap">{h}</div></a>')

    # manifest for the Caido plugin
    with open(os.path.join(out, "screenshots-manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)

    # self-contained HTML gallery
    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recon screenshots — {len(shots)} hosts</title>
<style>
  :root{{color-scheme:dark}}
  body{{margin:0;background:#0d1117;color:#e6edf3;font:14px system-ui,sans-serif}}
  header{{position:sticky;top:0;background:#161b22;padding:14px 18px;border-bottom:1px solid #30363d;display:flex;gap:14px;align-items:center;flex-wrap:wrap}}
  header h1{{font-size:16px;margin:0;color:#2ea043}}
  #q{{flex:1;min-width:200px;background:#0d1117;border:1px solid #30363d;color:#e6edf3;border-radius:6px;padding:8px 10px;font-size:14px}}
  .muted{{color:#8b949e}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px;padding:18px}}
  .card{{display:block;border:1px solid #30363d;border-radius:10px;overflow:hidden;background:#161b22;text-decoration:none;color:inherit;transition:.15s}}
  .card:hover{{border-color:#2ea043;transform:translateY(-2px)}}
  .card img{{width:100%;height:190px;object-fit:cover;object-position:top;background:#0d1117;display:block}}
  .cap{{padding:8px 10px;font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all;color:#58a6ff}}
</style></head><body>
<header>
  <h1>🔭 Recon screenshots</h1>
  <span class="muted">{len(shots)} hosts · click a card to open it</span>
  <input id="q" placeholder="filter hosts… (e.g. admin, api, dev)">
</header>
<div class="grid" id="grid">
{chr(10).join(cards)}
</div>
<script>
  // live client-side filter over the host captions
  const q=document.getElementById('q'),cards=[...document.querySelectorAll('.card')];
  q.addEventListener('input',()=>{{const t=q.value.toLowerCase();
    cards.forEach(c=>c.style.display=c.dataset.host.includes(t)?'':'none');}});
</script>
</body></html>"""
    out_html = os.path.join(out, "screenshots-gallery.html")
    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write(page)

    print(f"[gallery] {len(shots)} screenshots")
    print(f"[gallery] → {out_html}   (open this; self-contained, offline)")
    print(f"[gallery] → {os.path.join(out, 'screenshots-manifest.json')}   (for the Caido plugin)")


if __name__ == "__main__":
    main()
