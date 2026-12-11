/**
 * ============================================================================
 *  CONVERT WORKFLOW — WAF Bypass Multi-Encoder
 * ============================================================================
 *  WHAT IT DOES
 *    Takes your payload and outputs it in several encodings on separate lines so
 *    you can quickly try each against a filter/WAF: URL, double-URL, HTML
 *    entities (decimal + hex), unicode-escape, mixed case, and a comment-broken
 *    form. Pick whichever slips past the filter.
 *
 *  HOW TO USE
 *    Convert workflow: Convert Start -> Javascript(this) -> Convert End.
 *    Select a payload -> Convert -> WAF Bypass Multi-Encoder. Copy the variant
 *    you want into your request.
 *
 *  @param {BytesInput} input
 *  @param {SDK} sdk
 *  @returns {string}
 * ============================================================================
 */
export function run(input, sdk) {
  const s = sdk.asString(input);

  const urlEncode = (x) => x.replace(/[^A-Za-z0-9]/g, (c) => "%" + c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase());
  const doubleUrl = (x) => urlEncode(x).replace(/%/g, "%25");
  const htmlDec = (x) => x.replace(/[<>"'&/]/g, (c) => "&#" + c.charCodeAt(0) + ";");
  const htmlHex = (x) => x.replace(/[<>"'&/]/g, (c) => "&#x" + c.charCodeAt(0).toString(16) + ";");
  const unicode = (x) => x.replace(/[<>"'&]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  const mixedCase = (x) => x.replace(/[a-zA-Z]/g, (c, i) => (i % 2 ? c.toUpperCase() : c.toLowerCase()));
  const commentBreak = (x) => x.replace(/(alert|script|svg|img|onerror|onload)/gi, (m) => m.split("").join("/**/").length ? m.replace(/(.)/g, "$1") : m);

  const out = [
    `# original       : ${s}`,
    `# url-encoded    : ${urlEncode(s)}`,
    `# double-url     : ${doubleUrl(s)}`,
    `# html-decimal   : ${htmlDec(s)}`,
    `# html-hex       : ${htmlHex(s)}`,
    `# unicode-escape : ${unicode(s)}`,
    `# mixed-case     : ${mixedCase(s)}`,
  ].join("\n");

  sdk.console.log("WAF bypass variants generated.");
  return out;
}
