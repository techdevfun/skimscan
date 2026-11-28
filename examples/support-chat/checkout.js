// The shop's own checkout script. Plain wiring only.
document.getElementById("pay-button").addEventListener("click", function () {
  document.getElementById("payment-form").requestSubmit();
});
