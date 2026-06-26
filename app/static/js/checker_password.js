// Password checker — front-end glue.
(function () {
  "use strict";
  var form = document.getElementById("pw-form");
  var input = document.getElementById("pw-input");
  var minLenEl = document.getElementById("pw-minlen");
  var userEl = document.getElementById("pw-user");
  var result = document.getElementById("pw-result");
  var verdictEl = document.getElementById("pw-verdict");
  var scoreEl = document.getElementById("pw-score");
  var levelEl = document.getElementById("pw-level");
  var lengthEl = document.getElementById("pw-length");
  var poolEl = document.getElementById("pw-pool");
  var entropyRawEl = document.getElementById("pw-entropy-raw");
  var entropyEl = document.getElementById("pw-entropy");
  var findingsEl = document.getElementById("pw-findings");
  var sugEl = document.getElementById("pw-suggestions");
  var S = window.SafetyHub;

  if (!form) return;

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    var pw = input.value || "";
    if (!pw) return;
    var userInputs = [];
    if (userEl && userEl.value.trim()) userInputs.push(userEl.value.trim());
    try {
      var data = await S.postJSON("/api/check/password", {
        password: pw,
        min_length: parseInt(minLenEl.value, 10) || 12,
        user_inputs: userInputs,
      });
      S.showResult(result);
      S.renderVerdict(verdictEl, scoreEl, data.verdict, data.score);
      // The server already returns a translated level (e.g. "Strong" / "强")
      // so just use it directly.
      var ui = (window.SAFETY_HUB_I18N && window.SAFETY_HUB_I18N.ui) || {};
      var lvlLabel = ui.pw_level_lbl || "等级";
      levelEl.textContent = lvlLabel + ": " + (data.level || "—");
      lengthEl.textContent = data.input_length;
      poolEl.textContent = data.pool_size;
      entropyRawEl.textContent = data.raw_entropy_bits + " bits";
      entropyEl.textContent = data.entropy_bits + " bits";
      S.renderFindings(findingsEl, data.findings);
      // Suggestions
      sugEl.innerHTML = "";
      (data.suggestions || []).forEach(function (s) {
        var li = document.createElement("li");
        li.textContent = s;
        sugEl.appendChild(li);
      });
      result.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      alert("分析失败: " + err.message);
    }
  });
})();
