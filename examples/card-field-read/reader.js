// A first-party script that reads card fields by selector, and is NOT
// from an allowlisted payment provider. No CSP directive governs DOM
// reads, so this is silent - which is exactly why S5 exists.
(function () {
  var number = document.querySelector("#cardnumber");
  var cvv = document.getElementById("cvv");
  var expiry = document.querySelector('[name="expiry"]');
  window.__saw = [number, cvv, expiry].every(Boolean);
})();
