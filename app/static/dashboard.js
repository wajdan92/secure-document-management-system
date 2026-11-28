// Dashboard behaviour: drag-and-drop upload, tabs and search.
// External file because the Content-Security-Policy forbids inline scripts.
document.addEventListener("DOMContentLoaded", function () {
  // ---------- upload ----------
  var form = document.getElementById("upload-form");
  if (form) {
    var input = document.getElementById("file-input");
    var zone = document.getElementById("dropzone");
    var submit = document.getElementById("upload-submit");
    var clear = document.getElementById("upload-clear");
    var err = document.getElementById("upload-error");
    var empty = zone.querySelector(".dz-empty");
    var fileBox = zone.querySelector(".dz-file");
    var max = parseInt(input.getAttribute("data-max"), 10);

    function fmt(n) {
      var u = ["B", "KB", "MB", "GB"], i = 0;
      while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
      return (i ? n.toFixed(1) : n) + " " + u[i];
    }
    function update() {
      var f = input.files && input.files[0];
      err.hidden = true;
      zone.classList.remove("has-error");
      if (!f) {
        empty.hidden = false; fileBox.hidden = true; clear.hidden = true;
        zone.classList.remove("has-file"); submit.disabled = true;
        return;
      }
      document.getElementById("dz-name").textContent = f.name;
      document.getElementById("dz-size").textContent = fmt(f.size) + " · ready to encrypt";
      empty.hidden = true; fileBox.hidden = false; clear.hidden = false;
      zone.classList.add("has-file");
      if (f.size > max) {
        err.textContent = "This file is larger than the " + fmt(max) + " limit.";
        err.hidden = false; zone.classList.add("has-error"); submit.disabled = true;
      } else {
        submit.disabled = false;
      }
    }
    input.addEventListener("change", update);
    clear.addEventListener("click", function () { input.value = ""; update(); });

    ["dragenter", "dragover"].forEach(function (ev) {
      zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.add("is-drag"); });
    });
    ["dragleave", "dragend", "drop"].forEach(function (ev) {
      zone.addEventListener(ev, function () { zone.classList.remove("is-drag"); });
    });
    zone.addEventListener("drop", function (e) {
      e.preventDefault();
      if (e.dataTransfer && e.dataTransfer.files.length) {
        input.files = e.dataTransfer.files;
        update();
      }
    });
    form.addEventListener("submit", function (e) {
      if (submit.disabled || submit.classList.contains("is-loading")) { e.preventDefault(); return; }
      submit.classList.add("is-loading");
      submit.setAttribute("aria-busy", "true");
    });
    window.addEventListener("pageshow", function () {
      submit.classList.remove("is-loading");
      submit.removeAttribute("aria-busy");
      update();
    });
  }

  // ---------- tabs ----------
  var tabs = Array.prototype.slice.call(document.querySelectorAll('[role="tab"]'));
  function select(tab) {
    tabs.forEach(function (t) {
      var on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
    });
    try { sessionStorage.setItem("sd-tab", tab.id); } catch (e) {}
    applySearch();
  }
  tabs.forEach(function (t, i) {
    t.addEventListener("click", function () { select(t); });
    t.addEventListener("keydown", function (e) {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        var next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
        next.focus(); select(next);
      }
    });
  });
  try {
    var saved = sessionStorage.getItem("sd-tab");
    if (saved && document.getElementById(saved)) select(document.getElementById(saved));
  } catch (e) {}

  // ---------- search ----------
  var search = document.getElementById("doc-search");
  function applySearch() {
    if (!search) return;
    var q = search.value.trim().toLowerCase();
    document.querySelectorAll("[data-tabpanel]").forEach(function (panel) {
      var rows = panel.querySelectorAll("tbody tr");
      var shown = 0;
      rows.forEach(function (r) {
        var hit = !q || r.getAttribute("data-name").indexOf(q) !== -1;
        r.hidden = !hit;
        if (hit) shown++;
      });
      var none = panel.querySelector(".no-results");
      if (none) none.hidden = shown !== 0 || rows.length === 0;
    });
  }
  if (search) search.addEventListener("input", applySearch);
});
