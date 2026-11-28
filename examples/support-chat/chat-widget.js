// Stand-in for a legitimate video support-chat widget on a checkout
// page. It uses WebRTC for a video call, and nothing else: no data
// channel, no card-field read, no off-policy network call, no eval.
// S2 only fires when WebRTC rides with a card-field read, an
// off-policy exfil, or dynamic code on the same page, so this widget
// passes. Its host is allowlisted in this directory's config.
(function () {
  var pc = new RTCPeerConnection({
    iceServers: [{ urls: "stun:stun.example.invalid:3478" }],
  });
  navigator.mediaDevices.getUserMedia({ video: true, audio: true }).then(function (stream) {
    stream.getTracks().forEach(function (track) {
      pc.addTrack(track, stream);
    });
    window.__chatReady = true;
  });
})();
