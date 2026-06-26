// Email header checker — front-end glue.
(function () {
  "use strict";
  var form = document.getElementById("em-form");
  var input = document.getElementById("em-input");
  var clear = document.getElementById("em-clear");
  var result = document.getElementById("em-result");
  var verdictEl = document.getElementById("em-verdict");
  var scoreEl = document.getElementById("em-score");
  var findingsEl = document.getElementById("em-findings");
  var S = window.SafetyHub;

  var fields = [
    "em-from-display", "em-from-addr", "em-from-domain",
    "em-replyto", "em-returnpath", "em-subject",
    "em-spf", "em-dkim", "em-dmarc", "em-hops",
  ];

  if (!form) return;

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    var raw = input.value || "";
    if (!raw.trim()) return;
    try {
      var data = await S.postJSON("/api/check/email", { raw: raw });
      S.showResult(result);
      S.renderVerdict(verdictEl, scoreEl, data.verdict, data.score);
      var p = data.parsed || {};
      set("em-from-display", p.from_display);
      set("em-from-addr", p.from_address);
      set("em-from-domain", p.from_domain);
      set("em-replyto", p.reply_to);
      set("em-returnpath", p.return_path);
      set("em-subject", p.subject);
      setAuth("em-spf", p.spf);
      setAuth("em-dkim", p.dkim);
      setAuth("em-dmarc", p.dmarc);
      set("em-hops", String(p.hop_count || 0));
      S.renderFindings(findingsEl, data.findings);
      result.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      alert("分析失败: " + err.message);
    }
  });

  function set(id, value) {
    var el = document.getElementById(id);
    if (el) el.textContent = (value === null || value === undefined || value === "") ? "—" : value;
  }
  function setAuth(id, value) {
    var el = document.getElementById(id);
    if (!el) return;
    if (!value) { el.textContent = "—"; el.style.color = ""; return; }
    el.textContent = value;
    el.style.color = (value === "pass") ? "var(--ok)"
                  : (value === "fail" || value === "hardfail") ? "var(--danger)"
                  : (value === "softfail" || value === "none") ? "var(--warn)"
                  : "";
  }

  if (clear) {
    clear.addEventListener("click", function () {
      input.value = "";
      S.hideResult(result);
    });
  }
})();
