/**
 * Rules S1-S7: what skimscan checks on a checkout page, and the public
 * incidents each rule is anchored to. Facts below are from the public
 * reporting only (InfoHawk 27/11/2026, Guardio Labs 22/11/2026, Sansec
 * research March 2026, HeaderHawk on CSP violation reports). The number
 * of real cards stolen in either incident is UNKNOWN - this tool never
 * prints a victim count. The InfoHawk and PaperCut incidents used the
 * same technique; they have NOT been shown to share an attacker.
 */
import type { Severity } from "./types.js";

export interface RuleDef {
  id: string;
  name: string;
  severity: Severity;
  what: string;
  why: string;
  anchor: string;
}

export const RULES: RuleDef[] = [
  {
    id: "S1",
    name: "THIRD-PARTY-ON-PAYMENT",
    severity: "HIGH",
    what: "A script from a host outside the page origin and outside the allowlist runs on a payment page.",
    why: "All three InfoHawk entry points were a third-party file the shop did not write: a tampered marketing pixel (Lascana), a tampered cookie-banner install (Samsonite, American Tourister), and a file changed on the retailer's own CDN (Revolve, FWRD).",
    anchor:
      "InfoHawk News, 27/11/2026 - skimming scripts using WebRTC found on Lascana, Samsonite, American Tourister, Revolve, FWRD.",
  },
  {
    id: "S2",
    name: "WEBRTC-CHANNEL",
    severity: "HIGH",
    what: "A script opens a WebRTC data channel on a page that also reads card fields, exfiltrates off-policy, or runs dynamic code.",
    why: "The InfoHawk skimmer (steps 5-7) and the PaperCut stealer moved stolen card data over a WebRTC data channel through a Cloudflare TURN relay, outside connect-src. A plain video-chat widget does NOT fail this rule: WebRTC alone, with no card read, no off-policy exfil, and no dynamic code on the page, passes. See examples/support-chat.",
    anchor:
      "InfoHawk News, 27/11/2026 (steps 5-7 via turn.cloudflare.com); Guardio Labs, 22/11/2026 (PaperCut WebRTC to 89.116.171.109, UDP 40000). WebRTC itself is not the vulnerability - it is only a less-monitored channel than HTTP.",
  },
  {
    id: "S3",
    name: "DYNAMIC-CODE",
    severity: "HIGH",
    what: "A script uses eval(, Function(, or a chunk-load plus SHA-256 check before running code.",
    why: "The InfoHawk loader fetched the stealer in chunks, verified each chunk with SHA-256, then ran it with eval. The downloaded loader file looked harmless on its own.",
    anchor:
      "InfoHawk News, 27/11/2026 - loader Insds.js/gtage.js, chunked payload, SHA-256 check, eval.",
  },
  {
    id: "S4",
    name: "EXFIL-OUTSIDE-CSP",
    severity: "HIGH",
    what: "A script sends data with fetch, XHR, sendBeacon, or WebSocket to a host that is not in the page CSP connect-src.",
    why: "Only step 4 of the InfoHawk skimmer was a plain web request (GET /_cf/ice, POST /_cf/rel to northbridgeads) that connect-src could block. Steps 5-7 bypassed it over WebRTC, which is why S2 exists alongside S4.",
    anchor:
      "InfoHawk News, 27/11/2026; HeaderHawk - CSP violation reports catch some skimmer steps but never DOM reads or WebRTC exfil.",
  },
  {
    id: "S5",
    name: "CARD-FIELD-READ",
    severity: "MEDIUM",
    what: "A script that is not from an allowlisted payment provider reads card fields (card number, CVV, expiry) by selector.",
    why: "No CSP directive governs reading the DOM, so a script can read card fields silently while every network rule passes. The read itself makes no noise.",
    anchor:
      "HeaderHawk - no CSP directive governs DOM reads; InfoHawk News, 27/11/2026 - skimmer read card number, expiry, CVV, name, address, phone, email before the store validated payment.",
  },
  {
    id: "S6",
    name: "HOSTED-FORM-DRIFT",
    severity: "HIGH",
    what: "A hosted payment script pinned in skimscan.config.json changed hash since it was approved.",
    why: "PaperCut was one added line in the shared Payway card form used by 80 US newspaper checkouts from 13/11/2026. A pinned hash is the cheapest tripwire for exactly that change.",
    anchor:
      "Guardio Labs, 22/11/2026 - 80 checkouts, one line added to the shared Payway form, 102,749 downloads of the malicious file 13-19/11/2026 (jsDelivr stats).",
  },
  {
    id: "S7",
    name: "CSP-WEAK",
    severity: "MEDIUM",
    what: "The payment page has no CSP header, or its connect-src is too wide (*, https:, http:).",
    why: "Without a tight connect-src there is no policy for S4 to check against, and the one skimmer step a policy could have blocked (step 4) goes unblocked.",
    anchor:
      "InfoHawk News, 27/11/2026 - only step 4 was blockable by connect-src; HeaderHawk on CSP violation reports.",
  },
];

export function findRule(id: string): RuleDef | undefined {
  return RULES.find((r) => r.id.toUpperCase() === id.toUpperCase());
}

export const INCIDENTS: Record<string, string> = {
  infohawk: `InfoHawk - WebRTC card skimmer on 5 retailers (27/11/2026).
- Retailers: Lascana, Samsonite, American Tourister, Revolve, FWRD.
- Found in the week before Black Friday; reported to the parties 24/11/2026.
  Lascana removed the Quorum pixel 24/11 15:48 UTC; Quorum restored a clean
  pixel 24/11 21:09 UTC; Revolve and FWRD confirmed removal 25/11/2026.
- The skimmer ran only on mobile/touch screens and only on checkout pages,
  so desktop scans and homepage scans could not see it.
- It read card number, expiry, CVV, name, address, phone, and email, and
  sent them BEFORE the store validated payment, so a card could be taken
  even when the order was declined or cancelled.
- Loader Insds.js/gtage.js from an S3 bucket, 7 steps. Only step 4 was a
  plain web request (GET /_cf/ice, POST /_cf/rel to northbridgeads) that
  connect-src could block. Steps 5-7 ran over a WebRTC data channel via a
  Cloudflare TURN relay (turn.cloudflare.com), outside connect-src: the
  payload arrived in chunks, was SHA-256 checked, then run with eval.
- Entry points, same attacker infrastructure, attacker not named: a
  tampered Quorum marketing pixel (Lascana), a tampered Seers
  cookie-banner install (Samsonite, American Tourister), a file changed
  on Revolve's own CDN (Revolve, FWRD).
- The number of real cards stolen is UNKNOWN. InfoHawk: "we do not know
  how many, if any, shopper details may have been captured."
- Same article notes the Optimizely incident of 16/11/2026: malicious
  code reached sites of 178 organisations (Zoom, BBC, CNN) through Web
  Experimentation without changing those sites' own code.
- Source: InfoHawk News, 27/11/2026.`,
  papercut: `Guardio Labs - PaperCut card skimmer on 80 US newspaper checkouts (22/11/2026, updated 23/11/2026).
- 80 newspaper checkouts (Boston Herald, Denver Post, NY Daily News and
  others) through ONE added line in the shared Payway card form (Naviga
  platform), live from 13/11/2026.
- The loader posed as jQuery.1.3.1.js served via jsDelivr; the stealer was
  delivered per visitor over WebRTC to 89.116.171.109 (UDP 40000).
  Hovering the pay button sent the card data.
- 102,749 downloads of the malicious file 13-19/11/2026 (jsDelivr stats),
  about 15,000 per day. Removed after Guardio reported it on 19/11/2026.
- Guardio did NOT enter a test card and confirmed no number of real cards
  stolen. Guardio claims NO link between PaperCut and the InfoHawk
  incident: not the same server, account, or code as the Sansec skimmer
  or the October shop incidents. Same technique, not proven same attacker.
- Sansec reported the first WebRTC skimmer in March 2026 (a car maker,
  $100B+ revenue). Sansec counts 70,000+ stores that have carried a
  skimmer, 100,000+ including supply-chain victims.
- Source: Guardio Labs, 22/11/2026.`,
};
