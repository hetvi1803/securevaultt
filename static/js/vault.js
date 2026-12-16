/**
 * SecureVault Password Vault Interactive Controls
 * - Reveal/hide encrypted passwords via CSRF-protected POST /api/vault/reveal/<id>
 * - Copy username/password with automatic clipboard clearing countdown
 * - Populate Edit Credential modal safely
 * - Generate strong password directly inside Add/Edit modals
 */
(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    const vaultGrid = document.getElementById("vaultEntriesContainer");
    const clipboardTimeout = parseInt(
      (vaultGrid && vaultGrid.dataset.clipboardSeconds) || "20",
      10
    );

    async function fetchRevealedEntry(entryId) {
      const resp = await fetch(`/api/vault/reveal/${entryId}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": window.SecureVault.getCsrfToken(),
        },
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        throw new Error(data.error || "Unable to decrypt credential.");
      }
      return data;
    }

    // Reveal / Hide password toggle per card
    document.querySelectorAll("[data-reveal-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const entryId = btn.getAttribute("data-reveal-id");
        const displayEl = document.getElementById(`vaultPwMask-${entryId}`);
        const icon = btn.querySelector("i");
        if (!displayEl) return;

        if (displayEl.dataset.revealed === "true") {
          displayEl.textContent = "••••••••••••";
          displayEl.dataset.revealed = "false";
          if (icon) icon.className = "bi bi-eye";
          return;
        }

        btn.disabled = true;
        try {
          const entry = await fetchRevealedEntry(entryId);
          displayEl.textContent = entry.password;
          displayEl.dataset.revealed = "true";
          if (icon) icon.className = "bi bi-eye-slash";
        } catch (err) {
          window.SecureVault.showToast(err.message, "danger");
        } finally {
          btn.disabled = false;
        }
      });
    });

    // Copy password button
    document.querySelectorAll("[data-copy-pw-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const entryId = btn.getAttribute("data-copy-pw-id");
        btn.disabled = true;
        try {
          const entry = await fetchRevealedEntry(entryId);
          await window.SecureVault.copyToClipboard(
            entry.password,
            `${entry.title} password`,
            clipboardTimeout
          );
        } catch (err) {
          window.SecureVault.showToast(err.message, "danger");
        } finally {
          btn.disabled = false;
        }
      });
    });

    // Copy username button
    document.querySelectorAll("[data-copy-username]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const val = btn.getAttribute("data-copy-username");
        window.SecureVault.copyToClipboard(val, "Username");
      });
    });

    // Edit credential modal loader
    const editModalEl = document.getElementById("editCredentialModal");
    const editForm = document.getElementById("editCredentialForm");
    if (editModalEl && editForm && typeof bootstrap !== "undefined") {
      const editModal = new bootstrap.Modal(editModalEl);
      document.querySelectorAll("[data-edit-entry-id]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const entryId = btn.getAttribute("data-edit-entry-id");
          btn.disabled = true;
          try {
            const entry = await fetchRevealedEntry(entryId);
            editForm.action = `/vault/edit/${entry.id}`;
            document.getElementById("editTitle").value = entry.title;
            document.getElementById("editCategory").value = entry.category;
            document.getElementById("editUrl").value = entry.website_url;
            document.getElementById("editUsername").value = entry.username;
            document.getElementById("editPassword").value = entry.password;
            document.getElementById("editNotes").value = entry.notes;
            document.getElementById("editFavorite").checked = entry.is_favorite;
            editModal.show();
          } catch (err) {
            window.SecureVault.showToast(err.message, "danger");
          } finally {
            btn.disabled = false;
          }
        });
      });
    }

    // Quick password generators inside Add & Edit modals
    document.querySelectorAll("[data-modal-gen-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-modal-gen-target");
        const input = document.getElementById(targetId);
        if (!input || !window.SecureVaultGenerator) return;
        const pw = window.SecureVaultGenerator.generateLocalPassword({
          length: 18,
          upper: true,
          lower: true,
          digits: true,
          symbols: true,
          excludeAmbiguous: false,
        });
        input.value = pw;
        input.type = "text";
        window.SecureVault.showToast("Generated strong 18-character password.", "success");
      });
    });
  });
})();
