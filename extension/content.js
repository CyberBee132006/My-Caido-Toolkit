/**
 * ============================================================================
 *  BugHunter Recon Companion — content script
 * ============================================================================
 *  Runs on every page you visit and PASSIVELY harvests recon signal from what
 *  your browser already loaded — it sends NO extra requests. It extracts:
 *    - endpoints/paths referenced in the page and inline scripts
 *    - likely secrets (API keys, tokens) via common patterns
 *    - the page's tech fingerprint (frameworks, headers-in-meta, generators)
 *    - interesting query params already present on links/forms
 *  Results are stashed in chrome.storage per-origin; the popup shows them and
 *  lets you copy the origin into a Caido scope-include list.
 *
 *  AUTHORIZED TESTING ONLY. It only reads the current page's own DOM/scripts.
 *  EDIT ME: tune the regexes below to add your own secret/endpoint patterns.
 * ============================================================================
 */
(function () {
  "use strict";

  // --- secret patterns (high-signal; expand as needed) ---------------------
  const SECRET_PATTERNS = [
    ["AWS Access Key", /AKIA[0-9A-Z]{16}/g],
    ["Google API Key", /AIza[0-9A-Za-z\-_]{35}/g],
    ["Slack Token", /xox[baprs]-[0-9A-Za-z-]{10,}/g],
    ["Stripe Live Key", /sk_live_[0-9A-Za-z]{10,}/g],
    ["GitHub Token", /gh[pousr]_[0-9A-Za-z]{36,}/g],
    ["JWT", /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
    ["Bearer Token", /bearer\s+[A-Za-z0-9._\-]{20,}/gi],
    ["Private Key", /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g],
    ["Generic Secret", /(?:api[_-]?key|secret|passwd|password|token)\s*[:=]\s*["'][^"']{8,}["']/gi],
  ];

  // --- endpoint pattern: paths and absolute URLs ---------------------------
  const ENDPOINT_RE = /(?:https?:\/\/[^\s"'<>()]+|["'`](\/[a-zA-Z0-9_\-./]{2,}(?:\?[^"'`]*)?)["'`])/g;
  const INTERESTING_PARAM = /\b(id|uid|user|account|redirect|url|next|return|file|path|token|key|cmd|exec|debug|admin|callback|q|search)\b/i;

  // --- tech fingerprint hints ----------------------------------------------
  function fingerprint() {
    const t = new Set();
    const html = document.documentElement.outerHTML.slice(0, 50000);
    const gen = document.querySelector('meta[name="generator"]');
    if (gen) t.add("generator: " + gen.content);
    if (window.React || /_react|data-reactroot/i.test(html)) t.add("React");
    if (window.Vue || /__vue__|data-v-/i.test(html)) t.add("Vue");
    if (window.angular || /ng-version|ng-app/i.test(html)) t.add("Angular");
    if (/next\/static|__NEXT_DATA__/.test(html)) t.add("Next.js");
    if (/wp-content|wp-includes/.test(html)) t.add("WordPress");
    if (window.jQuery) t.add("jQuery " + (window.jQuery.fn ? window.jQuery.fn.jquery : ""));
    if (/csrf|xsrf/i.test(html)) t.add("CSRF token present");
    if (/graphql/i.test(html)) t.add("GraphQL referenced");
    return [...t];
  }

  // --- harvest from DOM + inline scripts -----------------------------------
  function harvest() {
    const scripts = [...document.scripts]
      .filter((s) => !s.src)
      .map((s) => s.textContent)
      .join("\n");
    const corpus = document.documentElement.outerHTML + "\n" + scripts;

    // secrets
    const secrets = [];
    for (const [name, re] of SECRET_PATTERNS) {
      const m = corpus.match(re);
      if (m) m.slice(0, 5).forEach((v) => secrets.push({ type: name, value: v.slice(0, 80) }));
    }

    // endpoints
    const endpoints = new Set();
    let m;
    ENDPOINT_RE.lastIndex = 0;
    while ((m = ENDPOINT_RE.exec(corpus)) !== null) {
      const e = (m[1] || m[0]).replace(/["'`]/g, "");
      if (e.length < 200 && !/\.(png|jpe?g|gif|svg|css|woff2?|ico)(\?|$)/i.test(e)) {
        endpoints.add(e);
      }
      if (endpoints.size > 400) break;
    }

    // interesting params from links/forms
    const params = new Set();
    [...document.querySelectorAll("a[href]")].forEach((a) => {
      try {
        new URL(a.href).searchParams.forEach((_, k) => {
          if (INTERESTING_PARAM.test(k)) params.add(k);
        });
      } catch (e) {}
    });
    [...document.querySelectorAll("form [name]")].forEach((el) => {
      if (INTERESTING_PARAM.test(el.name)) params.add(el.name);
    });

    return {
      origin: location.origin,
      url: location.href,
      tech: fingerprint(),
      secrets,
      endpoints: [...endpoints].slice(0, 300),
      params: [...params],
      scannedAt: new Date().toISOString(),
    };
  }

  // Store results per-origin so the popup can read them.
  try {
    const data = harvest();
    chrome.storage.local.get({ sites: {} }, (store) => {
      store.sites[data.origin] = data;
      chrome.storage.local.set({ sites: store.sites });
    });
  } catch (e) {
    console.warn("[BugHunter Recon] scan failed:", e);
  }
})();
