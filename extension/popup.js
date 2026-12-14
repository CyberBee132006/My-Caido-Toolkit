/**
 * BugHunter Recon Companion — popup.
 * Reads the active tab's stored scan results and renders them, with copy
 * buttons for Caido scope (the origin) and the harvested endpoint list.
 */
function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function flashCopied() {
  const c = document.getElementById("copied");
  c.style.display = "inline";
  setTimeout(() => (c.style.display = "none"), 1200);
}

function copy(text) {
  navigator.clipboard.writeText(text).then(flashCopied).catch(() => {
    // Fallback for restricted clipboard contexts.
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); flashCopied(); } catch (e) {}
    ta.remove();
  });
}

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  let origin = "";
  try { origin = new URL(tabs[0].url).origin; } catch (e) {}
  chrome.storage.local.get({ sites: {} }, (store) => {
    const d = store.sites[origin];
    if (!d) {
      document.getElementById("origin").textContent =
        "No scan yet for this page — reload it, then reopen.";
      return;
    }
    document.getElementById("origin").textContent = d.url;

    document.getElementById("tech").innerHTML =
      d.tech.length ? d.tech.map((t) => `<span class="pill">${esc(t)}</span>`).join("")
                    : '<span class="muted">none detected</span>';

    const sh = document.getElementById("secrets");
    if (d.secrets.length) {
      sh.innerHTML = d.secrets
        .map((s) => `<li class="secret"><b>${esc(s.type)}</b>: ${esc(s.value)}</li>`)
        .join("");
    } else {
      document.getElementById("secrets-h").style.opacity = ".5";
      sh.innerHTML = '<li class="muted">none found</li>';
    }

    document.getElementById("params").innerHTML =
      d.params.length ? d.params.map((p) => `<span class="pill">${esc(p)}</span>`).join("")
                      : '<span class="muted">none</span>';

    document.getElementById("epcount").textContent = `(${d.endpoints.length})`;
    document.getElementById("endpoints").innerHTML =
      d.endpoints.slice(0, 100).map((e) => `<li>${esc(e)}</li>`).join("");

    document.getElementById("copy-scope").onclick = () => {
      // Caido scope wildcard for the whole host.
      let host = "";
      try { host = new URL(d.url).hostname; } catch (e) {}
      copy(host ? `*.${host.replace(/^www\./, "")}\n${host}` : d.origin);
    };
    document.getElementById("copy-endpoints").onclick = () =>
      copy(d.endpoints.join("\n"));
  });
});
