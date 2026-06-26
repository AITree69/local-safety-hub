// Safety Hub — global front-end helpers.
// Exposes a tiny API for the per-checker scripts.

(function () {
  "use strict";

  /** Wire up the "example chips" — clicking fills the relevant input. */
  function wireChips() {
    document.querySelectorAll(".chip[data-fill]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        var value = chip.getAttribute("data-fill") || "";
        var target = chip.closest(".example-block, section")
                     .previousElementSibling;
        // Find the most plausible input/textarea on the page that
        // precedes this example block. Order: input[type=text] > textarea.
        var inputs = document.querySelectorAll(
          ".checker-form input[type=text], .checker-form input[type=url], .checker-form textarea"
        );
        for (var i = 0; i < inputs.length; i++) {
          var el = inputs[i];
          if (el.value === "" || el.dataset.lastChipFill === "true") {
            el.value = value;
            el.dataset.lastChipFill = "true";
            el.focus();
            return;
          }
        }
        // No empty input found — just set the first one.
        if (inputs[0]) {
          inputs[0].value = value;
          inputs[0].focus();
        }
      });
    });
  }

  /** Generic JSON POST helper. Returns parsed JSON or throws. */
  async function postJSON(url, body) {
    var res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    if (!res.ok) {
      var err;
      try { err = await res.json(); } catch (_) { err = { error: res.statusText }; }
      throw new Error(err.error || ("HTTP " + res.status));
    }
    return res.json();
  }

  /** Render a list of finding objects into a UL element. */
  function renderFindings(ul, findings) {
    ul.innerHTML = "";
    if (!findings || findings.length === 0) {
      var li = document.createElement("li");
      li.className = "ok";
      var noMsg = (window.SAFETY_HUB_I18N && window.SAFETY_HUB_I18N.ui && window.SAFETY_HUB_I18N.ui.no_findings) || "没有发现明显问题。";
      li.innerHTML = '<span class="code">OK</span>' + escapeHTML(noMsg);
      ul.appendChild(li);
      return;
    }
    var sevTable = (window.SAFETY_HUB_I18N && window.SAFETY_HUB_I18N.severity) || {};
    var lang = window.SAFETY_HUB_LANG || "zh";
    findings.forEach(function (f) {
      var li = document.createElement("li");
      li.className = f.severity || "info";
      var code = (f.code || "").toUpperCase();
      var sevLabel = (sevTable[lang] && sevTable[lang][f.severity]) || f.severity || "";
      var cat = f.category ? " <span class=\"code\">" + escapeHTML(f.category) + "</span>" : "";
      var sev = " <span class=\"code\">" + escapeHTML(sevLabel) + "</span>";
      li.innerHTML = '<span class="code">' + escapeHTML(code) + '</span>' + sev + cat +
                     escapeHTML(f.message || "");
      ul.appendChild(li);
    });
  }

  /** Render a verdict badge + score. */
  function renderVerdict(verdictEl, scoreEl, verdict, score) {
    var lang = window.SAFETY_HUB_LANG || "zh";
    var verdictTable = (window.SAFETY_HUB_I18N && window.SAFETY_HUB_I18N.verdict) || {};
    var label = (verdictTable[lang] && verdictTable[lang][verdict]) || verdict;
    verdictEl.textContent = label;
    verdictEl.className = "verdict-badge " + (verdict || "");
    if (typeof score === "number") {
      scoreEl.textContent = String(score);
    }
  }

  /** Show the result panel. */
  function showResult(panel) { panel.hidden = false; }

  /** Hide the result panel. */
  function hideResult(panel) { panel.hidden = true; }

  /** Minimal HTML escaping. */
  function escapeHTML(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  window.SafetyHub = {
    wireChips: wireChips,
    postJSON: postJSON,
    renderFindings: renderFindings,
    renderVerdict: renderVerdict,
    showResult: showResult,
    hideResult: hideResult,
    escapeHTML: escapeHTML,
  };

  document.addEventListener("DOMContentLoaded", function () {
    wireChips();
  });
})();
