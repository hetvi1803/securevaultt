/**
 * SecureVault Core Frontend Utilities
 * - CSRF token extraction for fetch() requests
 * - Toast notifications & confirmation dialogs
 * - Password visibility toggles
 * - Responsive sidebar drawer
 * - Clipboard copy with optional auto-clear countdown
 */
(function () {
  "use strict";

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function showToast(message, type = "info") {
    const container = document.getElementById("svToastContainer");
    if (!container) return;

    const iconMap = {
      success: "bi-check-circle-fill text-neon",
      danger: "bi-exclamation-triangle-fill text-danger",
      warning: "bi-shield-exclamation text-warning",
      info: "bi-info-circle-fill text-cyan",
    };

    const toastEl = document.createElement("div");
    toastEl.className = "toast sv-toast align-items-center border-0 show mb-2";
    toastEl.setAttribute("role", "alert");

    const wrapper = document.createElement("div");
    wrapper.className = "d-flex align-items-center p-3 gap-2";

    const icon = document.createElement("i");
    icon.className = `bi ${iconMap[type] || iconMap.info} fs-5`;

    const body = document.createElement("div");
    body.className = "flex-grow-1 small";
    body.textContent = message;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn-close btn-sm ms-2";
    closeBtn.addEventListener("click", () => toastEl.remove());

    wrapper.appendChild(icon);
    wrapper.appendChild(body);
    wrapper.appendChild(closeBtn);
    toastEl.appendChild(wrapper);
    container.appendChild(toastEl);

    setTimeout(() => {
      toastEl.remove();
    }, 4500);
  }

  async function copyToClipboard(text, label = "Value", clearSeconds = 0) {
    if (!text) {
      showToast(`Nothing to copy for ${label}.`, "warning");
      return false;
    }
    try {
      await navigator.clipboard.writeText(text);
      if (clearSeconds > 0) {
        showToast(
          `${label} copied to clipboard (auto-clearing in ${clearSeconds}s).`,
          "success"
        );
        setTimeout(async () => {
          try {
            const current = await navigator.clipboard.readText();
            if (current === text) {
              await navigator.clipboard.writeText("");
            }
          } catch (_) {
            // Browser clipboard read permission may be denied silently
          }
        }, clearSeconds * 1000);
      } else {
        showToast(`${label} copied to clipboard.`, "success");
      }
      return true;
    } catch (_) {
      showToast("Clipboard access blocked by browser.", "danger");
      return false;
    }
  }

  function initPasswordToggles() {
    document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-toggle-password");
        const input = document.getElementById(targetId);
        if (!input) return;
        const icon = btn.querySelector("i");
        if (input.type === "password") {
          input.type = "text";
          if (icon) icon.className = "bi bi-eye-slash";
        } else {
          input.type = "password";
          if (icon) icon.className = "bi bi-eye";
        }
      });
    });
  }

  function initSidebar() {
    const sidebar = document.getElementById("svSidebar");
    const backdrop = document.getElementById("svSidebarBackdrop");
    const toggleBtn = document.getElementById("svSidebarToggle");
    if (!sidebar || !toggleBtn) return;

    function toggle(open) {
      sidebar.classList.toggle("open", open);
      if (backdrop) backdrop.classList.toggle("open", open);
    }

    toggleBtn.addEventListener("click", () => {
      toggle(!sidebar.classList.contains("open"));
    });
    if (backdrop) {
      backdrop.addEventListener("click", () => toggle(false));
    }
  }

  function initConfirmDialogs() {
    const modalEl = document.getElementById("svConfirmModal");
    if (!modalEl || typeof bootstrap === "undefined") return;

    const bsModal = new bootstrap.Modal(modalEl);
    const titleEl = document.getElementById("svConfirmTitle");
    const bodyEl = document.getElementById("svConfirmBody");
    const okBtn = document.getElementById("svConfirmOkBtn");
    let pendingForm = null;

    document.querySelectorAll("form[data-confirm]").forEach((form) => {
      form.addEventListener("submit", (e) => {
        if (form.dataset.confirmed === "true") return;
        e.preventDefault();
        pendingForm = form;
        titleEl.textContent = form.getAttribute("data-confirm-title") || "Confirm Action";
        bodyEl.textContent =
          form.getAttribute("data-confirm") || "Are you sure you want to proceed?";
        bsModal.show();
      });
    });

    okBtn.addEventListener("click", () => {
      if (pendingForm) {
        pendingForm.dataset.confirmed = "true";
        bsModal.hide();
        pendingForm.submit();
      }
    });
  }

  function initFormLoaders() {
    document.querySelectorAll("form[data-loading]").forEach((form) => {
      form.addEventListener("submit", () => {
        if (form.hasAttribute("data-confirm") && form.dataset.confirmed !== "true") {
          return;
        }
        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn) {
          submitBtn.classList.add("btn-loading");
          const original = submitBtn.innerHTML;
          submitBtn.dataset.originalHtml = original;
          submitBtn.innerHTML =
            '<span class="spinner-border spinner-border-sm me-2" role="status"></span>Processing...';
        }
      });
    });
  }

  function initRegisterHelpers() {
    const sameCheck = document.getElementById("sameAsLoginCheck");
    const masterGroup = document.getElementById("masterPasswordFields");
    const masterInput = document.getElementById("masterPasswordInput");
    const confirmMasterInput = document.getElementById("confirmMasterPasswordInput");

    if (sameCheck && masterGroup) {
      const syncVisibility = () => {
        const isSame = sameCheck.checked;
        masterGroup.classList.toggle("d-none", isSame);
        if (masterInput) masterInput.required = !isSame;
        if (confirmMasterInput) confirmMasterInput.required = !isSame;
      };
      sameCheck.addEventListener("change", syncVisibility);
      syncVisibility();
    }

    const regPw = document.getElementById("registerPassword");
    const regBar = document.getElementById("registerStrengthBar");
    const regLabel = document.getElementById("registerStrengthLabel");
    if (regPw && regBar && regLabel && window.SecureVaultAnalyzer) {
      regPw.addEventListener("input", () => {
        const res = window.SecureVaultAnalyzer.analyze(regPw.value);
        regBar.style.width = `${res.score}%`;
        regBar.style.backgroundColor = res.color;
        regLabel.textContent = regPw.value ? `${res.level} (${res.score}/100)` : "";
      });
    }

    const copyRecBtn = document.getElementById("copyRecoveryCodeBtn");
    const recText = document.getElementById("recoveryCodeValue");
    if (copyRecBtn && recText) {
      copyRecBtn.addEventListener("click", () => {
        copyToClipboard(recText.textContent.trim(), "Recovery Code");
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    initPasswordToggles();
    initSidebar();
    initConfirmDialogs();
    initFormLoaders();
    initRegisterHelpers();
  });

  window.SecureVault = {
    getCsrfToken,
    showToast,
    copyToClipboard,
  };
})();
