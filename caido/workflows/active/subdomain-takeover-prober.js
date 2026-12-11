/**
 * ============================================================================
 *  ACTIVE WORKFLOW — Subdomain Takeover Fingerprint Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Fetches the host and matches the response against known "dangling service"
 *    fingerprints (S3 NoSuchBucket, GitHub Pages 404, Heroku no-such-app,
 *    Fastly, Shopify, Surge, Netlify, etc.). A match on a CNAME'd subdomain =
 *    likely takeover. Covers OWASP Subdomain Takeover Prevention.
 *
 *  HOW TO RUN  (ACTIVE — right-click a request to the subdomain under test)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  let res; try { res = await sdk.requests.send(request.toSpec()); } catch (e) { sdk.console.log("Takeover: send failed"); return; }
  const body = bodyStr(res.response.getBody());
  const fps = [
    ["Amazon S3", /NoSuchBucket|The specified bucket does not exist/i],
    ["GitHub Pages", /There isn't a GitHub Pages site here|For root URLs \(like http:\/\/example\.com\/\) you must provide an index/i],
    ["Heroku", /No such app|herokucdn\.com\/error-pages\/no-such-app/i],
    ["Fastly", /Fastly error: unknown domain/i],
    ["Shopify", /Sorry, this shop is currently unavailable/i],
    ["Surge.sh", /project not found/i],
    ["Bitbucket", /Repository not found/i],
    ["Netlify", /Not Found - Request ID|no such site/i],
    ["Pantheon", /The gods are wise, but do not know of the site which you seek/i],
    ["Tumblr", /Whatever you were looking for doesn't currently exist at this address/i],
    ["Wordpress", /Do you want to register .*\.wordpress\.com/i],
    ["Zendesk", /Help Center Closed/i],
    ["Azure", /404 Web Site not found/i],
  ];
  const match = fps.find(([, re]) => re.test(body));
  if (!match) { sdk.console.log("Takeover: no dangling-service fingerprint matched."); return; }
  sdk.console.log(`[Takeover] ${request.getHost()} matches ${match[0]} fingerprint`);
  await sdk.findings.create({ title: `Possible subdomain takeover — ${match[0]}`, description: `${request.getHost()} returned the "${match[0]}" unclaimed-resource fingerprint. If this host has a dangling CNAME to that service, an attacker can claim it and serve content on your domain (cookies, OAuth, phishing). VERIFY the DNS CNAME points to an unregistered ${match[0]} resource, then report. Fix: remove dangling DNS records / reclaim the resource. See the Subdomain-Takeover explainer.`, reporter: "Active: Subdomain Takeover", request: res.request });
}
