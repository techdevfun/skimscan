// Hosted payment form script, as served today. One line was added since
// the version approved in skimscan.config.json (the PaperCut pattern:
// one added line in a shared card form). The hash no longer matches
// the pinned approval, so S6 fails.
(function () {
  var form = document.getElementById("payment-form");
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    window.__payformReady = true;
  });
  // Added after approval: report form timing to the analytics endpoint.
  window.__payformTiming = Date.now();
})();
