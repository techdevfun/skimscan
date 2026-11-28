# Contributing to skimscan

## Bug reports

Open an issue with:

- the skimscan version (`skimscan --version` prints it),
- the command and its full output,
- the URL that misbehaves (only for a site you own or have permission
  to audit - skimscan never fetches a page you do not point it at).

## Development

```sh
npm install
npm run build
npm test          # unit + e2e
npm run test:live # live smoke (needs network; soft-skips offline)
npm run lint      # eslint + prettier
node scripts/preflight.js
```

## Rules for contributors

- Zero runtime dependencies. Keep it that way.
- The tool only fetches pages and scripts: it never runs page code,
  never submits a form, never enters card data, and never sends data
  anywhere except the fetch to the URL you gave it.
- Never print, log, or store a credential, token, or password. skimscan
  has no use for any of them.
- Public content is 100% ASCII English. No em dash - use a hyphen.
- A new rule needs a unit test, a fixture, and a line in the README
  only if it changes behavior users can see.
- Never write that a site "is compromised" or "is stealing cards".
  skimscan reports patterns found in a fetch, not a conviction. The
  words are detected, suspected, allegedly. A verdict is about the
  fetch, not about the site.
- Never invent a fixture for a real operating site. Fixtures are
  synthetic or clearly labelled RECONSTRUCTED from public reporting.
- Never state a victim count. The number of real cards stolen in the
  InfoHawk and PaperCut incidents is UNKNOWN.
