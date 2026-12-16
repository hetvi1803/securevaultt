/**
 * SecureVault AES-256-GCM Interactive Encryption & Decryption Lab
 */
(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    const encryptForm = document.getElementById("aesEncryptForm");
    const decryptForm = document.getElementById("aesDecryptForm");
    if (!encryptForm || !decryptForm) return;

    const encResultCard = document.getElementById("encResultCard");
    const encSaltEl = document.getElementById("encOutSalt");
    const encNonceEl = document.getElementById("encOutNonce");
    const encCipherEl = document.getElementById("encOutCiphertext");
    const encTagEl = document.getElementById("encOutTag");
    const encBundleEl = document.getElementById("encOutBundleJson");
    const sendToDecryptBtn = document.getElementById("sendBundleToDecryptBtn");
    const copyBundleBtn = document.getElementById("copyBundleJsonBtn");

    const decResultBox = document.getElementById("decResultBox");
    const decPlainEl = document.getElementById("decOutPlaintext");
    const decErrorBox = document.getElementById("decErrorBox");
    const decErrorMsg = document.getElementById("decErrorMessage");
    const genPassphraseBtn = document.getElementById("encGenPassphraseBtn");

    if (genPassphraseBtn && window.SecureVaultGenerator) {
      genPassphraseBtn.addEventListener("click", () => {
        const pw = window.SecureVaultGenerator.generateLocalPassword({
          length: 24,
          upper: true,
          lower: true,
          digits: true,
          symbols: true,
          excludeAmbiguous: true,
        });
        const input = document.getElementById("encPassphrase");
        input.value = pw;
        input.type = "text";
        window.SecureVault.showToast("Generated high-entropy passphrase.", "success");
      });
    }

    encryptForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const plaintext = document.getElementById("encPlaintext").value;
      const passphrase = document.getElementById("encPassphrase").value;
      const aad = document.getElementById("encAad").value;

      const btn = encryptForm.querySelector('button[type="submit"]');
      btn.disabled = true;
      try {
        const resp = await fetch("/api/encryption/encrypt", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": window.SecureVault.getCsrfToken(),
          },
          body: JSON.stringify({ plaintext, passphrase, aad }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          throw new Error(data.error || "Encryption failed.");
        }
        const res = data.result;
        encSaltEl.textContent = res.salt;
        encNonceEl.textContent = res.nonce;
        encCipherEl.textContent = res.ciphertext_only;
        encTagEl.textContent = res.auth_tag;
        encBundleEl.value = res.bundle_json;
        encResultCard.classList.remove("d-none");
        window.SecureVault.showToast("Plaintext encrypted with AES-256-GCM.", "success");
      } catch (err) {
        window.SecureVault.showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    if (sendToDecryptBtn) {
      sendToDecryptBtn.addEventListener("click", () => {
        document.getElementById("decBundleJson").value = encBundleEl.value;
        document.getElementById("decPassphrase").value =
          document.getElementById("encPassphrase").value;
        document.getElementById("decAad").value = document.getElementById("encAad").value;
        window.SecureVault.showToast(
          "Encrypted bundle loaded into Decrypt panel. Try modifying a byte to test GCM tamper detection!",
          "info"
        );
      });
    }

    if (copyBundleBtn) {
      copyBundleBtn.addEventListener("click", () => {
        window.SecureVault.copyToClipboard(encBundleEl.value, "Encrypted JSON Bundle");
      });
    }

    decryptForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      decResultBox.classList.add("d-none");
      decErrorBox.classList.add("d-none");

      const bundle_json = document.getElementById("decBundleJson").value;
      const passphrase = document.getElementById("decPassphrase").value;
      const aad = document.getElementById("decAad").value;

      const btn = decryptForm.querySelector('button[type="submit"]');
      btn.disabled = true;
      try {
        const resp = await fetch("/api/encryption/decrypt", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": window.SecureVault.getCsrfToken(),
          },
          body: JSON.stringify({ bundle_json, passphrase, aad }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          throw new Error(data.error || "Decryption failed.");
        }
        decPlainEl.textContent = data.result.plaintext;
        decResultBox.classList.remove("d-none");
        window.SecureVault.showToast("GCM Tag Verified & Plaintext Decrypted!", "success");
      } catch (err) {
        decErrorMsg.textContent = err.message;
        decErrorBox.classList.remove("d-none");
        window.SecureVault.showToast("Decryption rejected (integrity or key error).", "danger");
      } finally {
        btn.disabled = false;
      }
    });
  });
})();
