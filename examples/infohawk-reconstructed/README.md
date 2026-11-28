# infohawk-reconstructed - RECONSTRUCTED fixture

Rebuilt from the public InfoHawk reporting (27/11/2026): a WebRTC card
skimmer found on 5 retailers (Lascana, Samsonite, American Tourister,
Revolve, FWRD) in the week before Black Friday. The real loader was
`Insds.js` / `gtage.js` from an S3 bucket; the real exfil host was
`northbridgeads` (steps 4: `GET /_cf/ice`, `POST /_cf/rel`) and the
WebRTC data channel ran through a Cloudflare TURN relay
(`turn.cloudflare.com`).

Changes made for this fixture (so it is safe and testable):

- The exfil host is renamed to `example-ads.invalid`, which resolves
  nowhere. The loader is served from the local third-party origin
  (`localhost:18124`) instead of a real S3 bucket.
- No real card data is used: the form fields are empty in the test.
- The number of real cards stolen in the incident is UNKNOWN
  (InfoHawk: "we do not know how many, if any, shopper details may
  have been captured"). This fixture claims no victim count.

Mobile-only behaviour: the fixture server serves the loader script tag
only to mobile user agents, matching the reporting (the skimmer only
ran on mobile/touch checkout). Audit with the default mobile UA to see
the BLOCKED verdict; audit with `--desktop` to see the loader vanish.

Expected verdict: BLOCKED (S1, S2, S3, S4 fail). S5 does not fire: the
loader harvests inputs generically, with no card-field selector.
