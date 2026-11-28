# card-field-read

A checkout whose own first-party script reads the card fields by
selector (`#cardnumber`, `#cvv`, `[name="expiry"]`) and is NOT from an
allowlisted payment provider. No CSP directive governs DOM reads, so
this read is silent - which is exactly why S5 exists.

Expected verdict: REVIEW (only S5 fails, MEDIUM).
