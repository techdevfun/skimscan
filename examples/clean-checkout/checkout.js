// The shop's own checkout script. Plain wiring only, no card-field
// reads and no network calls.
document.getElementById("pay-button").addEventListener("click", function () {
  document.getElementById("payment-form").requestSubmit();
});
