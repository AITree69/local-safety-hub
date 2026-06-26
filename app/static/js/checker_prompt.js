// Prompt-injection checker — front-end glue.
(function () {
  "use strict";
  var form = document.getElementById("pi-form");
  var input = document.getElementById("pi-input");
  var clear = document.getElementById("pi-clear");
  var result = document.getElementById("pi-result");
  var verdictEl = document.getElementById("pi-verdict");
  var scoreEl = document.getElementById("pi-score");
  var lengthEl = document.getElementById("pi-length");
  var findingsEl = document.getElementById("pi-findings");
  var S = window.SafetyHub;

  if (!form) return;

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    var prompt = (input.value || "").trim();
    if (!prompt) return;
    try {
      var data = await S.postJSON("/api/check/prompt", { prompt: prompt });
      S.showResult(result);
      S.renderVerdict(verdictEl, scoreEl, data.verdict, data.score);
      var ui = (window.SAFETY_HUB_I18N && window.SAFETY_HUB_I18N.ui) || {};
      var lbl = ui.pi_length || "长度";
      lengthEl.textContent = lbl + ": " + data.input_length + " / chars";
      S.renderFindings(findingsEl, data.findings);
      result.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      alert("分析失败: " + err.message);
    }
  });

  if (clear) {
    clear.addEventListener("click", function () {
      input.value = "";
      S.hideResult(result);
    });
  }
})();
