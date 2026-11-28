# skimscan

Audit a checkout page for card-skimmer patterns before you deploy.

```sh
git clone https://github.com/techdevfun/skimscan.git
cd skimscan
npm install
npm run build
node dist/cli.js audit https://your-shop.example/checkout
```

![skimscan demo](demo/skimscan-demo.gif)

skimscan is a zero-dependency TypeScript CLI (Node 20+). It fetches a
page and every script on it, inventories them, checks 7 rules, and
prints a verdict - CLEAN, REVIEW, or BLOCKED - with an exit code your
CI gate can use. It runs no browser, executes no page code, submits
no form, and never touches card data.

## Why this exists

In the week before Black Friday 2026, card skimmers were found on 5
large retailers - Lascana, Samsonite, American Tourister, Revolve,
FWRD - and on 80 US newspaper checkouts. The modern skimmer does not
go over HTTP, so CSP and HTTP scanners cannot see it.

- **InfoHawk, 27/11/2026:** a skimmer on 5 retailers ran only on
  mobile/touch screens and only on checkout pages, so desktop scans
  and homepage scans could not see it. It read card number, expiry,
  CVV, name, address, phone, and email, and sent them BEFORE the
  store validated payment, so a card could be taken even when the
  order was declined or cancelled. The loader (`Insds.js` /
  `gtage.js`) came from an S3 bucket in 7 steps; only step 4 was a
  plain web request (`GET /_cf/ice`, `POST /_cf/rel` to
  `northbridgeads`) that `connect-src` could block. Steps 5-7 ran
  over a WebRTC data channel through a Cloudflare TURN relay, outside
  `connect-src`: the payload arrived in chunks, was SHA-256 checked,
  then run with `eval`. Entry points: a tampered Quorum marketing
  pixel (Lascana), a tampered Seers cookie-banner install
  (Samsonite, American Tourister), a file changed on Revolve's own
  CDN (Revolve, FWRD). Reported to the parties 24/11/2026; Lascana
  removed the pixel 24/11 15:48 UTC; Revolve and FWRD confirmed
  removal 25/11/2026.
- **Guardio Labs, 22/11/2026 (PaperCut):** 80 US newspaper checkouts
  (Boston Herald, Denver Post, NY Daily News and others) through ONE
  added line in the shared Payway card form (Naviga platform), live
  from 13/11/2026. The loader posed as `jQuery.1.3.1.js` via
  jsDelivr; the stealer was delivered per visitor over WebRTC to
  `89.116.171.109` (UDP 40000); hovering the pay button sent the
  card data. 102,749 downloads of the malicious file 13-19/11/2026
  (jsDelivr stats), about 15,000 per day. Removed after Guardio
  reported it on 19/11/2026.
- **Context:** Sansec reported the first WebRTC skimmer in March
  2026 and counts 70,000+ stores that have carried a skimmer,
  100,000+ including supply-chain victims. The same InfoHawk article
  notes the Optimizely incident of 16/11/2026, where malicious code
  reached sites of 178 organisations (Zoom, BBC, CNN) through Web
  Experimentation without changing those sites' own code.

Three facts this tool never forgets:

- The number of real cards stolen in either incident is UNKNOWN.
  InfoHawk: "we do not know how many, if any, shopper details may
  have been captured." Guardio did not enter a test card and confirmed
  no number of real cards stolen. This tool never prints a victim
  count.
- The InfoHawk and PaperCut incidents used the same technique. They
  have NOT been shown to share an attacker.
- WebRTC is not the vulnerability. It is only a less-monitored
  channel than HTTP.

## Commands

```sh
skimscan init [dir]                         # scaffold skimscan.config.json
skimscan audit <url> [--desktop] [--json] [--config <path>]
skimscan check <url> [--desktop] [--json] [--config <path>]
skimscan diff --baseline <baseline.json> <url> [--json] [--config <path>]
skimscan explain [rule]                     # try: S2, infohawk, papercut
```

Exit codes: 0 CLEAN, 1 BLOCKED or REVIEW (or diff drift), 2 input or
fetch error.

Audit fetches with a mobile user agent by default: the InfoHawk
skimmer only ran on mobile checkout. Use `--desktop` to compare. Only
audit sites you own or operate, or that you have permission to audit.

## Example: a clean checkout

```text
$ cd examples/clean-checkout
$ skimscan audit http://127.0.0.1:18123/clean-checkout/checkout.html
skimscan audit: http://127.0.0.1:18123/clean-checkout/checkout.html
user agent: mobile (mobile UA is the default - the InfoHawk skimmer only ran on mobile checkout)
scripts: 2 (2 external, 0 inline, 0 frame) - CSP: present

RULE  RESULT  SEVERITY  DETAIL
S1    PASS    HIGH      no third-party script outside the allowlist
S2    PASS    HIGH      no WebRTC data channel in page scripts
S3    PASS    HIGH      no eval/Function or chunk + SHA-256 pattern
S4    PASS    HIGH      no fetch/XHR/Beacon/WebSocket target outside connect-src
S5    PASS    MEDIUM    no non-provider script reads card fields
S6    SKIP    HIGH      no pinned scripts in config - nothing to compare
S7    PASS    MEDIUM    CSP present, connect-src: 'self' http://localhost:18124

VERDICT: CLEAN
No known skimmer pattern detected in this fetch - this does not prove the page is clean.
Only audit sites you own or operate, or that you have permission to audit.
config: skimscan.config.json
```

(The output above is the real output of the `examples/clean-checkout`
fixture. The `http://localhost:18124` host is the fixture's local
stand-in for a payment-provider host.)

## Example: the InfoHawk shape, reconstructed

```text
$ cd examples/infohawk-reconstructed
$ skimscan audit http://127.0.0.1:18123/infohawk-reconstructed/checkout.html
skimscan audit: http://127.0.0.1:18123/infohawk-reconstructed/checkout.html
user agent: mobile (mobile UA is the default - the InfoHawk skimmer only ran on mobile checkout)
scripts: 2 (2 external, 0 inline, 0 frame) - CSP: present

RULE  RESULT  SEVERITY  DETAIL
S1    FAIL    HIGH      1 third-party script(s) not in the allowlist
       - localhost:18124 (http://localhost:18124/infohawk-reconstructed/loader/Insds.js)
S2    FAIL    HIGH      WebRTC data channel in 1 script(s) together with off-policy exfil (S4)
       - http://localhost:18124/infohawk-reconstructed/loader/Insds.js
S3    FAIL    HIGH      1 script(s) use eval/Function or chunk-load with SHA-256 check
       - http://localhost:18124/infohawk-reconstructed/loader/Insds.js
S4    FAIL    HIGH      1 exfil target(s) outside CSP connect-src
       - example-ads.invalid (in http://localhost:18124/infohawk-reconstructed/loader/Insds.js)
S5    PASS    MEDIUM    no non-provider script reads card fields
S6    SKIP    HIGH      no pinned scripts in config - nothing to compare
S7    PASS    MEDIUM    CSP present, connect-src: 'self'

VERDICT: BLOCKED
Only audit sites you own or operate, or that you have permission to audit.
config: defaults (no config file)
```

Run the same URL with `--desktop` and the loader vanishes: the
fixture server serves the loader script tag only to mobile user
agents, matching the public reporting. That is the whole point of
the mobile default.

## Example: the PaperCut shape, reconstructed

```text
$ cd examples/papercut-reconstructed
$ skimscan audit http://127.0.0.1:18123/papercut-reconstructed/checkout.html
skimscan audit: http://127.0.0.1:18123/papercut-reconstructed/checkout.html
user agent: mobile (mobile UA is the default - the InfoHawk skimmer only ran on mobile checkout)
scripts: 2 (2 external, 0 inline, 0 frame) - CSP: present

RULE  RESULT  SEVERITY  DETAIL
S1    PASS    HIGH      no third-party script outside the allowlist
S2    FAIL    HIGH      WebRTC data channel in 1 script(s) together with off-policy exfil (S4)
       - http://127.0.0.1:18123/papercut-reconstructed/cdn/jquery-1.3.1.js
S3    PASS    HIGH      no eval/Function or chunk + SHA-256 pattern
S4    FAIL    HIGH      1 exfil target(s) outside CSP connect-src
       - 89.116.171.109:40000 (in http://127.0.0.1:18123/papercut-reconstructed/cdn/jquery-1.3.1.js)
S5    PASS    MEDIUM    no non-provider script reads card fields
S6    FAIL    HIGH      1 pinned script(s) changed hash since approval
       - http://127.0.0.1:18123/papercut-reconstructed/payform.js (expected 1ab693005116, got 26a29bd1f79b)
S7    PASS    MEDIUM    CSP present, connect-src: 'self'

VERDICT: BLOCKED
Only audit sites you own or operate, or that you have permission to audit.
config: skimscan.config.json
```

## The 7 rules

| Rule | Severity | What it flags |
| --- | --- | --- |
| S1 THIRD-PARTY-ON-PAYMENT | HIGH | A script from a host outside the page origin and outside the allowlist on a payment page |
| S2 WEBRTC-CHANNEL | HIGH | A WebRTC data channel in a script, together with a card-field read, an off-policy exfil, or dynamic code on the same page |
| S3 DYNAMIC-CODE | HIGH | `eval(`, `Function(`, or chunk-load with a SHA-256 check before running code |
| S4 EXFIL-OUTSIDE-CSP | HIGH | `fetch` / XHR / `sendBeacon` / WebSocket to a host not in the page CSP `connect-src` |
| S5 CARD-FIELD-READ | MEDIUM | A script that is not from an allowlisted payment provider reads card fields by selector |
| S6 HOSTED-FORM-DRIFT | HIGH | A hosted payment script pinned in the config changed hash since approval |
| S7 CSP-WEAK | MEDIUM | No CSP header, or `connect-src` too wide (`*`, `https:`, `http:`) |

Verdict: BLOCKED if any HIGH rule fails; REVIEW if only MEDIUM rules
fail; CLEAN if every rule passes. CLEAN means "no known skimmer
pattern detected in this fetch", not "proven clean".

S2 is deliberately gated: a plain video-chat widget on a checkout
page does NOT fail it. WebRTC only fails when it rides with a
card-field read, an off-policy exfil, or dynamic code on the same
page. See `examples/support-chat` (expected CLEAN).

S4 is skipped when the page has no CSP header at all: there is no
policy to check against, and S7 already fails for the missing header.

## CI gate

```sh
skimscan check https://your-shop.example/checkout
# CLEAN https://your-shop.example/checkout        (exit 0)
# BLOCKED https://your-shop.example/checkout (failed: S1, S2, S3, S4)  (exit 1)
```

`check` prints one line and an exit code. Use `audit --json` when a
later step needs the full inventory.

## Drift: catch the one added line

PaperCut was one added line in a shared form. `diff` compares the
current script inventory against an approved baseline:

```sh
skimscan audit --desktop --json https://your-shop.example/checkout > baseline.json
# ... later, or after a deploy ...
skimscan diff --baseline baseline.json https://your-shop.example/checkout
```

Exit 1 when a script appears that is not in the baseline and not in
the allowlist, or when a script that was in the baseline changed
hash. A new same-origin or inline script fails the gate too: it is
new code on the checkout. Re-approve the inventory with a fresh
`audit --json` baseline to clear the gate.

## Config

`skimscan init` writes `skimscan.config.json`:

```json
{
  "version": 1,
  "allowlistHosts": [],
  "paymentProviders": [
    "js.stripe.com",
    "checkout.stripe.com",
    "www.paypal.com",
    "www.braintreegateway.com",
    "js.braintreegateway.com",
    "checkoutshopper-live.adyen.com"
  ],
  "pinnedScripts": {}
}
```

- `allowlistHosts`: hosts allowed to load scripts on the payment
  page (marketing pixel, cookie banner, CDN). Trim
  `paymentProviders` to the providers you actually use.
- `paymentProviders`: hosts allowed to read card fields (S5
  exemption). A provider script that reads card fields is doing its
  job; a non-provider script that does it is not.
- `pinnedScripts`: map of hosted payment script URL to its approved
  SHA-256 hash (`sha256:` prefix optional). S6 fails when the hash
  changes.

Audit loads `--config <path>` if given, else `./skimscan.config.json`
in the working directory, else built-in defaults (empty allowlist).

## Where rivals beat us

- **Sansec eComscan / Shield / Watch** has live threat intel and
  server-side scanning: eComscan finds backdoors in files and the
  database, which skimscan can never see from the client. eComscan
  is a commercial paid product - Sansec publishes no prices on its
  pricing page (tiers Secure, Advanced and Enterprise, checked
  28/11/2026) - and is Magento-focused. skimscan is a
  free local CLI that any stack can run in CI; it only audits the
  client side (HTML + script + header).
- **Google CSP Evaluator** analyses a CSP policy deeper than
  skimscan (syntax, directive by directive). skimscan only checks
  `connect-src` coverage against the hosts actually observed.
- **Runtime scanners and production monitoring** see real behaviour
  over time. skimscan is a point-in-time static audit: it cannot see
  a skimmer that only activates at certain hours or for certain
  visitors.
- skimscan does NOT prove a page is clean. It proves that no known
  pattern and no host outside the policy were found in that one
  fetch.

## Honest limits

- Static fetch only (HTML + script + CSP header). No browser, no
  runtime behaviour. A checkout rendered client-side may hide its
  real scripts from a static fetch: `audit` warns when a page has
  very few scripts. A headless-browser mode is on the roadmap.
- No CSP directive governs reading the DOM, so S5 is a heuristic
  over explicit card-field selectors, not a guarantee.
- A fetch blocked by bot defense (403/429) is reported as a fetch
  error (exit 2). skimscan does not retry blindly and does not spoof
  user agents beyond the standard mobile/desktop pair.
- 100% local: the tool sends the page URL only to that page itself
  (and each script URL to its own host). It never prints card data:
  it never reads form values at all, only field names and code
  patterns.

## Examples

Run the fixtures with the local server (`node
scripts/serve-fixtures.js`, pages on `http://127.0.0.1:18123`):

| Fixture | Expected verdict |
| --- | --- |
| `examples/infohawk-reconstructed` | BLOCKED (S1, S2, S3, S4) |
| `examples/papercut-reconstructed` | BLOCKED (S2, S4, S6) |
| `examples/clean-checkout` | CLEAN |
| `examples/review-checkout` | REVIEW (S7) |
| `examples/card-field-read` | REVIEW (S5) |
| `examples/support-chat` | CLEAN (legitimate WebRTC video chat) |

RECONSTRUCTED fixtures are labelled in their own README files. The
exfil host in the InfoHawk fixture is renamed to
`example-ads.invalid` so it points nowhere real. The published IOCs
(the `89.116.171.109` PaperCut endpoint, the `northbridgeads` host
name in the docs) come from the public writeups. No fixture uses
real card data; the test card pattern `4111...` is the published
test-card pattern, used only in docs, never entered into the tool.

## Roadmap

- SARIF output for `audit --json` (web findings fit SARIF well).
- Headless-browser fetch for client-rendered checkouts.
- Slack/email notification is intentionally NOT in the tool: the
  exit code and `--json` output are the integration point for CI.

## Development

```sh
npm install
npm run build
npm test          # unit + e2e (34 tests)
npm run test:live # live smoke (soft-skips when a source is unreachable)
npm run lint      # eslint + prettier
node scripts/preflight.js
```
