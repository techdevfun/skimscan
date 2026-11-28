# Examples

Run them with the local fixture server (used by the tests and the demo):

```sh
node scripts/serve-fixtures.js
```

Pages are served from `http://127.0.0.1:18123/<fixture>/checkout.html`;
the third-party origin is `http://localhost:18124`.

| Fixture | Provenance | Expected verdict |
| --- | --- | --- |
| `infohawk-reconstructed` | Rebuilt from the public InfoHawk reporting, 27/11/2026 | BLOCKED (S1, S2, S3, S4) |
| `papercut-reconstructed` | Rebuilt from the public Guardio Labs reporting, 22/11/2026 | BLOCKED (S2, S4, S6) |
| `clean-checkout` | Synthetic clean checkout | CLEAN |
| `review-checkout` | Synthetic checkout, `connect-src *` | REVIEW (S7) |
| `card-field-read` | Synthetic checkout, first-party card-field read | REVIEW (S5) |
| `support-chat` | Negative fixture: legitimate WebRTC video chat | CLEAN |

RECONSTRUCTED fixtures are labelled in their own README files. The
exfil host in the InfoHawk fixture is renamed to `example-ads.invalid`
so it points nowhere real, and no fixture uses real card data. The
published IOCs (the `89.116.171.109` PaperCut endpoint, the
`northbridgeads` host name in the docs) come from the public writeups
linked in each fixture README. The number of real cards stolen in
either incident is UNKNOWN and is never stated as a number anywhere
in this repo.
