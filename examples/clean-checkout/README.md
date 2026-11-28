# clean-checkout

A checkout that should pass every rule.

- Only two scripts: the shop's own `checkout.js` (same origin) and a
  payment-provider script (`pay.js`) served from the local third-party
  origin `localhost:18124`, allowlisted in this directory's
  `skimscan.config.json`.
- The provider script reads the card fields, which is its job; it is
  exempt from S5 because its host is in `paymentProviders`.
- CSP is present and tight: `connect-src 'self' http://localhost:18124`.

Expected verdict: CLEAN. Note what CLEAN means: no known skimmer
pattern was detected in this fetch. It does not prove the page is
clean.
