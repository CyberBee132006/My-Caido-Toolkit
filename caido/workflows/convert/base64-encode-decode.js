/**
 * ============================================================================
 *  CONVERT WORKFLOW — Base64 Encode / Decode (auto)
 * ============================================================================
 *  WHAT IT DOES
 *    Use in Match & Replace or a Convert node to transform the selected value.
 *    If the input looks like valid base64 it DECODES it; otherwise it ENCODES.
 *    Handy for JWT segments, basic-auth, and base64-wrapped parameters.
 *
 *  HOW TO USE
 *    Convert workflow: Convert Start -> Javascript(this) -> Convert End.
 *    Or call from Match & Replace on a captured group.
 *
 *  @param {string} input
 *  @returns {string}
 * ============================================================================
 */
export function run(input, sdk) {
  const s = (input == null ? "" : String(input)).trim();
  const b64ish = /^[A-Za-z0-9+/_-]+={0,2}$/.test(s) && s.length % 4 !== 1 && s.length >= 4;
  const dec = (x) => { try { return typeof atob === "function" ? atob(x.replace(/-/g, "+").replace(/_/g, "/")) : Buffer.from(x, "base64").toString("binary"); } catch (e) { return null; } };
  const enc = (x) => { try { return typeof btoa === "function" ? btoa(x) : Buffer.from(x).toString("base64"); } catch (e) { return x; } };
  if (b64ish) { const d = dec(s); if (d && /[\x09\x0a\x0d\x20-\x7e]/.test(d)) return d; }
  return enc(s);
}
