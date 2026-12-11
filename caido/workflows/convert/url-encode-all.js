/**
 * ============================================================================
 *  CONVERT WORKFLOW — URL-Encode (full / double)
 * ============================================================================
 *  WHAT IT DOES
 *    Percent-encodes EVERY character of the input (not just reserved ones), which
 *    is a common WAF / filter bypass for injection payloads. Set DOUBLE=true for
 *    double-encoding (%2527 style) used against decode-once filters.
 *
 *  HOW TO USE
 *    Convert workflow, or Match & Replace on a payload capture group.
 *
 *  @param {string} input
 *  @returns {string}
 * ============================================================================
 */
export function run(input, sdk) {
  const DOUBLE = false; // flip to true for double-encoding
  const s = input == null ? "" : String(input);
  const once = s.split("").map((ch) => {
    const code = ch.charCodeAt(0);
    return "%" + code.toString(16).toUpperCase().padStart(2, "0");
  }).join("");
  if (!DOUBLE) return once;
  return once.replace(/%/g, "%25");
}
