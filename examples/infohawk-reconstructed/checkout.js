// The shop's own checkout script. Deliberately plain: it wires the pay
// button and nothing else, so it triggers no rule on its own.
document.getElementById("pay-button").addEventListener("click", function () {
  document.getElementById("payment-form").requestSubmit();
});
