// URL checker — front-end glue.
(function () {
  "use strict";
  var form = document.getElementById("url-form");
  var input = document.getElementById("url-input");
  var result = document.getElementById("url-result");
  var verdictEl = document.getElementById("url-verdict");
  var scoreEl = document.getElementById("url-score");
  var schemeEl = document.getElementById("url-scheme");
  var hostEl = document.getElementById("url-host");
  var findingsEl = document.getElementById("url-findings");
  var S = window.SafetyHub;

  if (!form) return;

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    var url = (input.value || "").trim();
    if (!url) return;
    try {
      var data = await S.postJSON("/api/check/url", { url: url });
      S.showResult(result);
      S.renderVerdict(verdictEl, scoreEl, data.verdict, data.score);
      schemeEl.textContent = data.scheme || "—";
      hostEl.textContent = data.host || "—";
      S.renderFindings(findingsEl, data.findings);
      result.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      alert("分析失败: " + err.message);
    }
  });
})();
