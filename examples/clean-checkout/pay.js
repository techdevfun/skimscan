// Stand-in for an allowlisted payment-provider script. It reads the
// card fields, which is its job, but it is exempt from S5 because its
// host (localhost, the local stand-in for a real provider host) is in
// paymentProviders in this directory's skimscan.config.json. It uses
// no eval, no WebRTC, and no off-policy network call.
(function () {
  var number = document.querySelector('[name="cardnumber"]');
  var expiry = document.querySelector('[name="expiry"]');
  var cvv = document.querySelector('[name="cvv"]');
  window.__providerFields = [number, expiry, cvv].every(Boolean);
})();
