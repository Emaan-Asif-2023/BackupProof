// All behaviour lives in this file because the CSP forbids inline scripts and handlers.

// 1. Confirmation prompt for high-impact actions.
document.addEventListener("submit", function (e) {
  var msg = e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) e.preventDefault();
});

// 2. Start menu: close on outside click, Escape, or choosing a link.
(function () {
  var menu = document.querySelector(".startmenu");
  if (!menu) return;
  document.addEventListener("click", function (e) { if (menu.open && !menu.contains(e.target)) menu.open = false; });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && menu.open) { menu.open = false; menu.querySelector("summary").focus(); }
  });
})();

// 3. Title-bar buttons: roll up, full width, close to taskbar (click the taskbar button to bring it back).
(function () {
  var win = document.getElementById("appwin");
  if (!win) return;
  var chip = document.getElementById("taskwin");
  var max = win.querySelector('[data-win="max"]');
  win.addEventListener("click", function (e) {
    var b = e.target.closest("[data-win]");
    if (!b) return;
    var act = b.getAttribute("data-win");
    if (act === "min") win.classList.toggle("is-min");
    if (act === "max") { var on = win.classList.toggle("is-max"); max.setAttribute("aria-pressed", on ? "true" : "false"); }
    if (act === "close") { win.classList.add("is-closed"); if (chip) { chip.hidden = false; chip.focus(); } }
  });
  if (chip) chip.addEventListener("click", function () {
    win.classList.remove("is-closed", "is-min"); chip.hidden = true;
    var h = win.querySelector("h1, .wb"); if (h) h.focus && h.focus();
  });
})();

// 4. "Copying files" window while a backup is added (forms marked data-loading).
(function () {
  var box = document.getElementById("loader");
  if (!box) return;
  var forms = document.querySelectorAll("form[data-loading]");
  function hide() {
    box.hidden = true; document.body.classList.remove("busy");
    forms.forEach(function (f) { f.querySelectorAll("button[type=submit]").forEach(function (b) { b.disabled = false; }); });
  }
  var timer = null;
  document.addEventListener("submit", function (e) {
    var f = e.target;
    if (e.defaultPrevented || !f.hasAttribute || !f.hasAttribute("data-loading")) return;
    e.preventDefault(); // hold the submit briefly so the window is actually seen, then send it
    if (timer) return;
    var t = document.getElementById("loader-title"); if (t) t.textContent = f.getAttribute("data-loading");
    var s = document.getElementById("loader-status"); if (s) s.textContent = f.getAttribute("data-loading-text") || "Working\u2026";
    box.hidden = false; document.body.classList.add("busy");
    f.querySelectorAll("button[type=submit]").forEach(function (b) { b.disabled = true; });
    var c = document.getElementById("loader-cancel"); if (c) c.focus();
    timer = setTimeout(function () { timer = null; HTMLFormElement.prototype.submit.call(f); }, 1500);
  });
  var cancel = document.getElementById("loader-cancel");
  if (cancel) cancel.addEventListener("click", function () { if (timer) { clearTimeout(timer); timer = null; } window.stop(); hide(); });
  window.addEventListener("pageshow", function (e) { if (e.persisted) hide(); }); // back button
})();

// 5. Pixel calendar for date fields. The field stays a normal form field that submits YYYY-MM-DD.
(function () {
  var MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  var DOW = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
  var current = null;
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function fmt(d) { return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }
  function parse(v) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v || "");
    if (!m) return null;
    var d = new Date(+m[1], +m[2] - 1, +m[3]);
    return d.getMonth() === +m[2] - 1 ? d : null;
  }
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text) n.textContent = text; return n; }
  function btn(text, label, cls) {
    var b = el("button", cls, text); b.type = "button"; if (label) b.setAttribute("aria-label", label); return b;
  }
  function icon() {
    var NS = "http://www.w3.org/2000/svg", svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 10 10"); svg.setAttribute("aria-hidden", "true");
    // pixel calendar: ink frame, pink header band, dots for days
    [[0, 1, 10, 9, "#1c1b20"], [1, 3, 8, 6, "#fcf7f1"], [1, 1, 8, 2, "#d78eab"], [2, 0, 1, 2, "#1c1b20"], [7, 0, 1, 2, "#1c1b20"],
     [2, 4, 2, 1, "#593a49"], [5, 4, 2, 1, "#593a49"], [2, 6, 2, 1, "#593a49"], [5, 6, 2, 1, "#593a49"]].forEach(function (r) {
      var q = document.createElementNS(NS, "rect");
      q.setAttribute("x", r[0]); q.setAttribute("y", r[1]); q.setAttribute("width", r[2]); q.setAttribute("height", r[3]); q.setAttribute("fill", r[4]);
      svg.appendChild(q);
    });
    return svg;
  }
  function closeCal(focusInput) {
    if (!current) return;
    current.pop.hidden = true; current.open.setAttribute("aria-expanded", "false");
    if (focusInput) current.input.focus();
    current = null;
  }
  function init(input) {
    var wrap = el("span", "datefield");
    input.parentNode.insertBefore(wrap, input); wrap.appendChild(input);
    input.type = "text"; input.placeholder = "YYYY-MM-DD"; input.maxLength = 10; input.autocomplete = "off";
    input.pattern = "\\d{4}-\\d{2}-\\d{2}"; input.title = "Date as YYYY-MM-DD, or use the calendar button";
    var open = btn("", "Choose date", "datebtn"); open.appendChild(icon());
    open.setAttribute("aria-haspopup", "dialog"); open.setAttribute("aria-expanded", "false");
    var pop = el("div", "calendar"); pop.hidden = true; pop.setAttribute("role", "dialog"); pop.setAttribute("aria-label", "Choose a date");
    wrap.appendChild(open); wrap.appendChild(pop);
    var view, cursor;

    function render(focus) {
      pop.textContent = "";
      var y = view.getFullYear(), m = view.getMonth(), sel = parse(input.value), today = new Date();
      var head = el("div", "cal-head");
      var prevY = btn("\u00ab", "Previous year"), prevM = btn("\u2039", "Previous month"), nextM = btn("\u203a", "Next month"), nextY = btn("\u00bb", "Next year");
      var title = el("div", "cal-title", MONTHS[m] + " " + y); title.setAttribute("aria-live", "polite");
      [prevY, prevM, title, nextM, nextY].forEach(function (n) { head.appendChild(n); });
      prevY.onclick = function () { view = new Date(y - 1, m, 1); cursor = new Date(y - 1, m, 1); render(true); };
      prevM.onclick = function () { view = new Date(y, m - 1, 1); cursor = new Date(y, m - 1, 1); render(true); };
      nextM.onclick = function () { view = new Date(y, m + 1, 1); cursor = new Date(y, m + 1, 1); render(true); };
      nextY.onclick = function () { view = new Date(y + 1, m, 1); cursor = new Date(y + 1, m, 1); render(true); };
      pop.appendChild(head);
      var grid = el("div", "cal-grid"); grid.setAttribute("role", "grid");
      DOW.forEach(function (d) { grid.appendChild(el("div", "cal-dow", d)); });
      var first = new Date(y, m, 1), lead = (first.getDay() + 6) % 7, start = new Date(y, m, 1 - lead), toFocus = null;
      for (var i = 0; i < 42; i++) {
        var d = new Date(start.getFullYear(), start.getMonth(), start.getDate() + i);
        var b = btn(String(d.getDate()), fmt(d), "cal-day" + (d.getMonth() !== m ? " other" : ""));
        b.setAttribute("data-date", fmt(d));
        b.setAttribute("aria-pressed", sel && fmt(sel) === fmt(d) ? "true" : "false");
        if (fmt(d) === fmt(today)) b.setAttribute("aria-current", "date");
        var isCursor = fmt(d) === fmt(cursor);
        b.tabIndex = isCursor ? 0 : -1;
        if (isCursor) toFocus = b;
        grid.appendChild(b);
      }
      pop.appendChild(grid);
      var foot = el("div", "cal-foot"), t = btn("Today"), c = btn("Clear");
      t.onclick = function () { input.value = fmt(new Date()); closeCal(true); input.dispatchEvent(new Event("change", { bubbles: true })); };
      c.onclick = function () { input.value = ""; closeCal(true); input.dispatchEvent(new Event("change", { bubbles: true })); };
      foot.appendChild(c); foot.appendChild(t); pop.appendChild(foot);
      if (focus && toFocus) toFocus.focus();
    }
    function show() {
      closeCal(false);
      var d = parse(input.value) || new Date();
      view = new Date(d.getFullYear(), d.getMonth(), 1); cursor = d;
      render(false);
      pop.hidden = false; pop.classList.remove("to-left");
      if (pop.getBoundingClientRect().right > window.innerWidth - 8) pop.classList.add("to-left");
      open.setAttribute("aria-expanded", "true"); current = { pop: pop, open: open, input: input };
      var f = pop.querySelector('.cal-day[tabindex="0"]'); if (f) f.focus();
    }
    open.addEventListener("click", function () { if (current && current.pop === pop) closeCal(false); else show(); });
    input.addEventListener("keydown", function (e) { if (e.key === "ArrowDown" && e.altKey) { e.preventDefault(); show(); } });
    pop.addEventListener("click", function (e) {
      var b = e.target.closest(".cal-day"); if (!b) return;
      input.value = b.getAttribute("data-date"); closeCal(true);
      input.dispatchEvent(new Event("change", { bubbles: true }));
    });
    pop.addEventListener("keydown", function (e) {
      var step = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 }[e.key];
      if (e.key === "Escape") { e.preventDefault(); closeCal(true); return; }
      if (e.key === "PageUp" || e.key === "PageDown") step = 0;
      if (step === undefined || !e.target.classList.contains("cal-day")) return;
      e.preventDefault();
      var c = parse(e.target.getAttribute("data-date"));
      cursor = e.key === "PageUp" ? new Date(c.getFullYear(), c.getMonth() - 1, 1)
             : e.key === "PageDown" ? new Date(c.getFullYear(), c.getMonth() + 1, 1)
             : new Date(c.getFullYear(), c.getMonth(), c.getDate() + step);
      view = new Date(cursor.getFullYear(), cursor.getMonth(), 1);
      render(true);
    });
  }
  document.addEventListener("click", function (e) { if (current && !current.pop.parentNode.contains(e.target)) closeCal(false); });
  document.querySelectorAll('input[type="date"]').forEach(init);
})();
