# review-checkout

A checkout with exactly one MEDIUM failure: its CSP `connect-src` is
`*`, so any host is allowed and S4 has nothing to enforce.

Expected verdict: REVIEW (only S7 fails).
