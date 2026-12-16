/**
 * SecureVault Cryptographic Password Generator (Client-Side CSPRNG + API Option)
 */
(function () {
  "use strict";

  const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const LOWER = "abcdefghijklmnopqrstuvwxyz";
  const DIGITS = "0123456789";
  const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/";
  const AMBIGUOUS = new Set(["0", "O", "1", "l", "I", "|", "`", "'", '"']);

  function secureRandomIndex(max) {
    const array = new Uint32Array(1);
    const limit = Math.floor(0xffffffff / max) * max;
    let rand;
    do {
      window.crypto.getRandomValues(array);
      rand = array[0];
    } while (rand >= limit);
    return rand % max;
  }

  function generateLocalPassword(opts) {
    const pools = [];
    const filterAmbiguous = (chars) =>
      opts.excludeAmbiguous
        ? [...chars].filter((c) => !AMBIGUOUS.has(c)).join("")
        : chars;

    if (opts.upper) pools.push(filterAmbiguous(UPPER));
    if (opts.lower) pools.push(filterAmbiguous(LOWER));
    if (opts.digits) pools.push(filterAmbiguous(DIGITS));
    if (opts.symbols) pools.push(filterAmbiguous(SYMBOLS));

    const validPools = pools.filter((p) => p.length > 0);
    if (validPools.length === 0) {
      throw new Error("Select at least one character category.");
    }

    const combined = validPools.join("");
    const result = validPools.map((p) => p[secureRandomIndex(p.length)]);

    while (result.length < opts.length) {
      result.push(combined[secureRandomIndex(combined.length)]);
    }

    // Fisher-Yates shuffle with CSPRNG
    for (let i = result.length - 1; i > 0; i--) {
      const j = secureRandomIndex(i + 1);
      [result[i], result[j]] = [result[j], result[i]];
    }
    return result.join("");
  }

  document.addEventListener("DOMContentLoaded", () => {
    const outputEl = document.getElementById("generatedPasswordOutput");
    if (!outputEl) return;

    const lengthSlider = document.getElementById("genLengthSlider");
    const lengthInput = document.getElementById("genLengthInput");
    const upperChk = document.getElementById("genUpper");
    const lowerChk = document.getElementById("genLower");
    const digitsChk = document.getElementById("genDigits");
    const symbolsChk = document.getElementById("genSymbols");
    const ambigChk = document.getElementById("genAmbiguous");
    const generateBtn = document.getElementById("generatePasswordBtn");
    const serverGenBtn = document.getElementById("generateServerBtn");
    const copyBtn = document.getElementById("copyGeneratedBtn");

    const strengthBar = document.getElementById("genStrengthBar");
    const strengthBadge = document.getElementById("genStrengthBadge");
    const entropyText = document.getElementById("genEntropyText");
    const crackText = document.getElementById("genCrackTimeText");

    function getOpts() {
      const len = Math.max(8, Math.min(64, parseInt(lengthInput.value || "16", 10)));
      return {
        length: len,
        upper: upperChk.checked,
        lower: lowerChk.checked,
        digits: digitsChk.checked,
        symbols: symbolsChk.checked,
        excludeAmbiguous: ambigChk.checked,
      };
    }

    function updateAnalysisDisplay(pw) {
      if (!window.SecureVaultAnalyzer) return;
      const res = window.SecureVaultAnalyzer.analyze(pw);
      strengthBar.style.width = `${res.score}%`;
      strengthBar.style.backgroundColor = res.color;
      strengthBadge.textContent = `${res.level} (${res.score}/100)`;
      strengthBadge.style.color = res.color;
      entropyText.textContent = `${res.entropyBits} bits`;
      crackText.textContent = res.crackTime;
    }

    function runLocalGeneration() {
      try {
        const pw = generateLocalPassword(getOpts());
        outputEl.value = pw;
        updateAnalysisDisplay(pw);
      } catch (err) {
        window.SecureVault.showToast(err.message, "warning");
      }
    }

    async function runServerGeneration() {
      const opts = getOpts();
      serverGenBtn.disabled = true;
      try {
        const resp = await fetch("/api/generate-password", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": window.SecureVault.getCsrfToken(),
          },
          body: JSON.stringify({
            length: opts.length,
            upper: opts.upper,
            lower: opts.lower,
            digits: opts.digits,
            symbols: opts.symbols,
            exclude_ambiguous: opts.excludeAmbiguous,
          }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          throw new Error(data.error || "Failed to generate password.");
        }
        outputEl.value = data.password;
        updateAnalysisDisplay(data.password);
        window.SecureVault.showToast("Generated via server CSPRNG (`secrets`).", "success");
      } catch (err) {
        window.SecureVault.showToast(err.message, "danger");
      } finally {
        serverGenBtn.disabled = false;
      }
    }

    lengthSlider.addEventListener("input", () => {
      lengthInput.value = lengthSlider.value;
      runLocalGeneration();
    });

    lengthInput.addEventListener("change", () => {
      const clamped = Math.max(8, Math.min(64, parseInt(lengthInput.value || "16", 10)));
      lengthInput.value = clamped;
      lengthSlider.value = clamped;
      runLocalGeneration();
    });

    [upperChk, lowerChk, digitsChk, symbolsChk, ambigChk].forEach((chk) => {
      chk.addEventListener("change", runLocalGeneration);
    });

    generateBtn.addEventListener("click", runLocalGeneration);
    if (serverGenBtn) {
      serverGenBtn.addEventListener("click", runServerGeneration);
    }
    copyBtn.addEventListener("click", () => {
      window.SecureVault.copyToClipboard(outputEl.value, "Generated Password");
    });

    runLocalGeneration();
  });

  window.SecureVaultGenerator = { generateLocalPassword };
})();
