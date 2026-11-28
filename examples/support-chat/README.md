# support-chat - negative fixture

A checkout with a legitimate video support-chat widget that uses
WebRTC. This is the false-positive guard for S2 (risk R2 in the
blueprint): a plain video call must NOT fail the WebRTC rule.

The widget uses `RTCPeerConnection` + `getUserMedia` only: no data
channel, no card-field read, no off-policy network call, no eval.
S2 only fires when WebRTC rides with a card-field read, an
off-policy exfil, or dynamic code on the same page, so this page
passes S2. The widget host is allowlisted, so S1 passes too.

Expected verdict: CLEAN.
