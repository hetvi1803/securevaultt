/**
 * SecureVault Local Password Strength Checker
 * Privacy guarantee: ALL analysis happens 100% locally in the browser.
 * Passwords entered here are NEVER transmitted to any server.
 */
(function () {
  "use strict";

  const COMMON_PATTERNS = [
    "password",
    "passw0rd",
    "123456",
    "12345678",
    "qwerty",
    "abc123",
    "admin",
    "welcome",
    "letmein",
    "monkey",
    "dragon",
    "iloveyou",
    "football",
    "sunshine",
    "master",
    "superman",
    "securevault",
  ];

  const KEYBOARD_WALKS = ["qwerty", "asdfgh", "zxcvbn", "qazwsx", "123456", "098765"];

  function hasSequence(pw, minLen = 4) {
    const lower = pw.toLowerCase();
    if (lower.length < minLen) return false;
    let asc = 1;
    let desc = 1;
    for (let i = 1; i < lower.length; i++) {
      const prev = lower[i - 1];
      const curr = lower[i];
      const alnum = /[a-z0-9]/.test(prev) && /[a-z0-9]/.test(curr);
      const diff = curr.charCodeAt(0) - prev.charCodeAt(0);
      if (alnum && diff === 1) {
        asc++;
        desc = 1;
      } else if (alnum && diff === -1) {
        desc++;
        asc = 1;
      } else {
        asc = 1;
        desc = 1;
      }
      if (asc >= minLen || desc >= minLen) return true;
    }
    return false;
  }

  function estimateCrackTime(entropyBits) {
    if (entropyBits <= 0) return "Instant";
    const guessesPerSec = 1e10;
    const seconds = Math.pow(2, Math.min(entropyBits, 128)) / (2 * guessesPerSec);
    if (seconds < 1) return "Instant (< 1 second)";
    if (seconds < 60) return `${Math.floor(seconds)} seconds`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)} minutes`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)} hours`;
    if (seconds < 86400 * 365) return `${Math.floor(seconds / 86400)} days`;
    const years = seconds / (86400 * 365.25);
    if (years < 1000) return `${Math.floor(years).toLocaleString()} years`;
    if (years < 1e6) return `${(years / 1000).toFixed(1)} thousand years`;
    if (years < 1e9) return `${(years / 1e6).toFixed(1)} million years`;
    return "Centuries+";
  }

  function analyze(password) {
    if (!password) {
      return {
        score: 0,
        level: "Empty",
        color: "#64748b",
        entropyBits: 0,
        crackTime: "N/A",
        checks: {
          length12: false,
          upper: false,
          lower: false,
          digits: false,
          symbols: false,
          noPatterns: false,
        },
        warnings: [],
        recommendations: ["Type a password above to run local strength diagnostics."],
      };
    }

    const len = password.length;
    const upper = /[A-Z]/.test(password);
    const lower = /[a-z]/.test(password);
    const digits = /[0-9]/.test(password);
    const symbols = /[^A-Za-z0-9]/.test(password);

    let pool = 0;
    if (lower) pool += 26;
    if (upper) pool += 26;
    if (digits) pool += 10;
    if (symbols) pool += 32;

    const entropyBits = Number((len * Math.log2(Math.max(pool, 1))).toFixed(1));
    const lowerPw = password.toLowerCase();
    const warnings = [];
    const recommendations = [];
    let penalties = 0;

    if (COMMON_PATTERNS.some((p) => lowerPw.includes(p))) {
      penalties += 35;
      warnings.push("Contains a common dictionary password or breached pattern.");
      recommendations.push("Eliminate common words like 'password', 'admin', or '123456'.");
    }
    if (KEYBOARD_WALKS.some((w) => lowerPw.includes(w))) {
      penalties += 20;
      warnings.push("Contains a predictable keyboard walk (e.g., qwerty).");
      recommendations.push("Avoid adjacent keyboard rows.");
    }
    if (hasSequence(password)) {
      penalties += 15;
      warnings.push("Contains sequential characters (e.g., 1234 or abcd).");
      recommendations.push("Break up ascending or descending sequences.");
    }
    if (/(.)\1{2,}/.test(password)) {
      penalties += 15;
      warnings.push("Contains 3+ repeated characters in a row.");
      recommendations.push("Avoid repeating characters consecutively.");
    }
    if (/(19\d\d|20[0-3]\d)/.test(password)) {
      penalties += 10;
      warnings.push("Contains a year pattern that cracking tools target early.");
    }

    let score = 0;
    if (len >= 8) score += 15;
    if (len >= 12) score += 20;
    if (len >= 16) score += 15;
    if (len >= 20) score += 10;
    score += ([upper, lower, digits, symbols].filter(Boolean).length) * 10;
    score = Math.max(0, Math.min(100, score - penalties));

    let level = "Very Weak";
    let color = "#ff4d6d";
    if (score >= 90) {
      level = "Very Strong";
      color = "#00ff88";
    } else if (score >= 75) {
      level = "Strong";
      color = "#22d3ee";
    } else if (score >= 50) {
      level = "Fair";
      color = "#fbbf24";
    } else if (score >= 25) {
      level = "Weak";
      color = "#fb923c";
    }

    if (len < 12) recommendations.push("Increase length to at least 12-16 characters.");
    if (!upper) recommendations.push("Add uppercase letters (A-Z).");
    if (!lower) recommendations.push("Add lowercase letters (a-z).");
    if (!digits) recommendations.push("Add numeric digits (0-9).");
    if (!symbols) recommendations.push("Add special symbols (!@#$%^&*).");
    if (recommendations.length === 0 && score >= 75) {
      recommendations.push("Strong password! Make sure it is never reused on another site.");
    }

    return {
      score,
      level,
      color,
      entropyBits,
      crackTime: estimateCrackTime(entropyBits),
      checks: {
        length12: len >= 12,
        upper,
        lower,
        digits,
        symbols,
        noPatterns: penalties === 0,
      },
      warnings,
      recommendations,
    };
  }

  document.addEventListener("DOMContentLoaded", () => {
    const inputEl = document.getElementById("checkerPasswordInput");
    if (!inputEl) return;

    const barEl = document.getElementById("checkerStrengthBar");
    const levelEl = document.getElementById("checkerLevelText");
    const scoreEl = document.getElementById("checkerScoreText");
    const entropyEl = document.getElementById("checkerEntropyText");
    const crackEl = document.getElementById("checkerCrackTimeText");
    const warningsList = document.getElementById("checkerWarningsList");
    const recsList = document.getElementById("checkerRecsList");
    const clearBtn = document.getElementById("checkerClearBtn");

    function updateCriteriaBadge(id, passed) {
      const el = document.getElementById(id);
      if (!el) return;
      const icon = el.querySelector("i");
      el.classList.toggle("text-neon", passed);
      el.classList.toggle("text-muted-cyber", !passed);
      if (icon) {
        icon.className = passed ? "bi bi-check-circle-fill me-2" : "bi bi-circle me-2";
      }
    }

    function renderList(ul, items, emptyText, isWarning) {
      ul.innerHTML = "";
      if (!items.length) {
        const li = document.createElement("li");
        li.className = "text-muted-cyber small";
        li.textContent = emptyText;
        ul.appendChild(li);
        return;
      }
      items.forEach((msg) => {
        const li = document.createElement("li");
        li.className = isWarning ? "text-warning small mb-1" : "text-light small mb-1";
        li.innerHTML = `<i class="bi ${isWarning ? "bi-exclamation-triangle" : "bi-lightbulb"} me-2"></i>`;
        const span = document.createElement("span");
        span.textContent = msg;
        li.appendChild(span);
        ul.appendChild(li);
      });
    }

    function evaluate() {
      const res = analyze(inputEl.value);
      barEl.style.width = `${res.score}%`;
      barEl.style.backgroundColor = res.color;
      levelEl.textContent = res.level;
      levelEl.style.color = res.color;
      scoreEl.textContent = `${res.score} / 100`;
      entropyEl.textContent = `${res.entropyBits} bits`;
      crackEl.textContent = res.crackTime;

      updateCriteriaBadge("chkLen12", res.checks.length12);
      updateCriteriaBadge("chkUpper", res.checks.upper);
      updateCriteriaBadge("chkLower", res.checks.lower);
      updateCriteriaBadge("chkDigits", res.checks.digits);
      updateCriteriaBadge("chkSymbols", res.checks.symbols);
      updateCriteriaBadge("chkPatterns", res.checks.noPatterns);

      renderList(
        warningsList,
        res.warnings,
        inputEl.value ? "No common patterns or predictable sequences detected." : "Waiting for input...",
        true
      );
      renderList(recsList, res.recommendations, "No recommendations.", false);
    }

    inputEl.addEventListener("input", evaluate);
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        inputEl.value = "";
        evaluate();
      });
    }
    evaluate();
  });

  window.SecureVaultAnalyzer = { analyze };
})();
