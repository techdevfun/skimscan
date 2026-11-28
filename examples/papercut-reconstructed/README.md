# papercut-reconstructed - RECONSTRUCTED fixture

Rebuilt from the public Guardio Labs reporting on PaperCut
(22/11/2026, updated 23/11/2026): 80 US newspaper checkouts hit
through ONE added line in the shared Payway card form (Naviga
platform), live from 13/11/2026. 102,749 downloads of the malicious
file 13-19/11/2026 (jsDelivr stats), about 15,000 per day. The loader
posed as `jQuery.1.3.1.js` via jsDelivr; the stealer was delivered per
visitor over WebRTC to `89.116.171.109` (UDP 40000); hovering the pay
button sent the card data.

Changes made for this fixture:

- The loader and the form are served from the local origin, not from
  jsDelivr or a real newspaper site.
- The exfil endpoint is rendered as a WebSocket URL literal so a
  static audit can see it; the IP is the published IOC.
- `payform.js` carries one line added after the version pinned in
  `skimscan.config.json`, so S6 (hosted-form drift) fires.
- Guardio did NOT enter a test card and confirmed no number of real
  cards stolen. Guardio claims NO link between PaperCut and the
  InfoHawk incident (not the same server, account, or code). Same
  technique, not proven same attacker.

Expected verdict: BLOCKED (S2, S4, S6 fail). S1 does not fire (both
scripts are same-origin). S5 does not fire (generic input harvest,
no card-field selector). S3 does not fire (no eval or chunk + SHA).
