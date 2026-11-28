// Sign-in and registration page behaviour.
// Loaded as an external file because the Content-Security-Policy forbids inline
// scripts. These checks only improve the experience; the server re-validates
// everything.
document.addEventListener("DOMContentLoaded", function () {
  var form = document.querySelector("[data-auth-form]");
  if (!form) return;
  var submit = form.querySelector('button[type="submit"]');

  // ---------- show / hide password ----------
  form.querySelectorAll("[data-pw-toggle]").forEach(function (btn) {
    var input = btn.parentElement.querySelector("input");
    btn.addEventListener("click", function () {
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", String(show));
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
      input.focus();
    });
  });

  // ---------- Caps Lock warning ----------
  form.querySelectorAll("[data-caps]").forEach(function (input) {
    var warn = input.closest(".field").querySelector("[data-caps-warning]");
    if (!warn) return;
    function check(e) { if (e.getModifierState) warn.hidden = !e.getModifierState("CapsLock"); }
    input.addEventListener("keydown", check);
    input.addEventListener("keyup", check);
    input.addEventListener("blur", function () { warn.hidden = true; });
  });

  // ---------- password rules + strength meter ----------
  var RULES = {
    length: function (v) { return v.length >= 10; },
    upper: function (v) { return /[A-Z]/.test(v); },
    lower: function (v) { return /[a-z]/.test(v); },
    digit: function (v) { return /\d/.test(v); },
  };
  // index = number of rules met (0-4); 5 = all rules + long or has a symbol
  var LEVELS = [
    { label: "Password strength", cls: "" },
    { label: "Weak", cls: "lvl-1" },
    { label: "Fair", cls: "lvl-2" },
    { label: "Almost there", cls: "lvl-3" },
    { label: "Good", cls: "lvl-4" },
    { label: "Strong", cls: "lvl-5" },
  ];
  function rulesMet(v) {
    var met = {};
    Object.keys(RULES).forEach(function (k) { met[k] = RULES[k](v); });
    return met;
  }
  var strengthInput = form.querySelector("[data-strength]");
  if (strengthInput) {
    var field = strengthInput.closest(".field");
    var meter = field.querySelector("[data-strength-meter]");
    var label = field.querySelector("[data-strength-label]");
    var ruleItems = field.querySelectorAll("[data-rule]");
    strengthInput.addEventListener("input", function () {
      var v = strengthInput.value;
      var met = rulesMet(v);
      var count = 0;
      ruleItems.forEach(function (li) {
        var ok = met[li.getAttribute("data-rule")];
        li.classList.toggle("ok", ok);
        if (ok) count++;
      });
      var level = v === "" ? 0 : count;
      if (count === 4) level = (v.length >= 14 || /[^A-Za-z0-9]/.test(v)) ? 5 : 4;
      meter.className = "strength " + LEVELS[level].cls;
      meter.setAttribute("data-bars", String(Math.min(level, 4)));
      label.textContent = LEVELS[level].label;
    });
  }

  // ---------- validation ----------
  function fieldError(input) {
    var v = input.value;
    if (input.hasAttribute("data-required") && (input.type === "password" ? v === "" : v.trim() === ""))
      return input.getAttribute("data-required");
    var pattern = input.getAttribute("data-pattern");
    if (pattern && !new RegExp(pattern).test(v.trim())) return input.getAttribute("data-pattern-msg");
    if (input.hasAttribute("data-strength")) {
      var met = rulesMet(v);
      if (!Object.keys(met).every(function (k) { return met[k]; }))
        return "Your password does not meet all the requirements below.";
    }
    var matchId = input.getAttribute("data-match");
    if (matchId && v !== document.getElementById(matchId).value) return input.getAttribute("data-match-msg");
    return null;
  }
  function show(input, msg) {
    var f = input.closest(".field");
    var err = f.querySelector(".field-error");
    f.classList.toggle("has-error", !!msg);
    err.hidden = !msg;
    err.textContent = msg || "";
    input.setAttribute("aria-invalid", msg ? "true" : "false");
  }

  var inputs = Array.prototype.slice.call(form.querySelectorAll("input[data-required]"));
  inputs.forEach(function (input) {
    // Clear the error as soon as the user fixes it; validate fully on blur.
    input.addEventListener("input", function () {
      if (input.closest(".field").classList.contains("has-error")) show(input, fieldError(input));
      updateMatch();
    });
    input.addEventListener("blur", function () {
      if (input.value !== "") show(input, fieldError(input));
    });
  });

  // ---------- confirm-password tick ----------
  var confirm = form.querySelector("[data-match]");
  function updateMatch() {
    if (!confirm) return;
    var other = document.getElementById(confirm.getAttribute("data-match"));
    var tick = confirm.parentElement.querySelector("[data-match-ok]");
    tick.hidden = !(confirm.value !== "" && confirm.value === other.value);
  }

  // ---------- submit ----------
  form.addEventListener("submit", function (e) {
    var first = null;
    inputs.forEach(function (input) {
      var msg = fieldError(input);
      show(input, msg);
      if (msg && !first) first = input;
    });
    if (first) { e.preventDefault(); first.focus(); return; }
    if (submit.classList.contains("is-loading")) { e.preventDefault(); return; }
    submit.classList.add("is-loading");
    submit.setAttribute("aria-busy", "true");
  });

  window.addEventListener("pageshow", function () {
    submit.classList.remove("is-loading");
    submit.removeAttribute("aria-busy");
  });
});
