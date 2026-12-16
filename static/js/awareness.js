/**
 * SecureVault Cybersecurity Awareness Quiz Runner
 */
(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    const quizForm = document.getElementById("cyberQuizForm");
    if (!quizForm) return;

    const resultCard = document.getElementById("quizResultCard");
    const scoreHeading = document.getElementById("quizScoreHeading");
    const scoreSub = document.getElementById("quizScoreSub");
    const resetBtn = document.getElementById("quizResetBtn");

    quizForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const answers = {};
      const blocks = quizForm.querySelectorAll("[data-question-id]");
      blocks.forEach((block) => {
        const qid = block.getAttribute("data-question-id");
        const checked = block.querySelector(`input[name="q_${qid}"]:checked`);
        if (checked) {
          answers[qid] = parseInt(checked.value, 10);
        }
      });

      const submitBtn = quizForm.querySelector('button[type="submit"]');
      submitBtn.disabled = true;
      try {
        const resp = await fetch("/api/awareness/quiz", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": window.SecureVault.getCsrfToken(),
          },
          body: JSON.stringify({ answers }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          throw new Error(data.error || "Quiz submission failed.");
        }

        scoreHeading.textContent = `${data.score} / ${data.total} (${data.percentage}%)`;
        scoreSub.textContent =
          data.percentage >= 80
            ? "Outstanding cybersecurity awareness! You understand modern defensive engineering."
            : data.percentage >= 50
            ? "Solid foundation. Review the highlighted explanations below to sharpen your knowledge."
            : "Needs review. Read the educational modules and explanations below, then retake the quiz.";
        resultCard.classList.remove("d-none");

        data.details.forEach((item) => {
          const feedbackEl = document.getElementById(`quizFeedback-${item.id}`);
          if (!feedbackEl) return;
          feedbackEl.classList.remove("d-none", "text-neon", "text-danger");
          feedbackEl.classList.add(item.correct ? "text-neon" : "text-danger");
          feedbackEl.textContent = `${item.correct ? "Correct: " : "Incorrect: "}${item.explanation}`;
        });

        resultCard.scrollIntoView({ behavior: "smooth", block: "center" });
        window.SecureVault.showToast(
          `Quiz graded: ${data.score}/${data.total} (${data.percentage}%)`,
          data.percentage >= 70 ? "success" : "info"
        );
      } catch (err) {
        window.SecureVault.showToast(err.message, "danger");
      } finally {
        submitBtn.disabled = false;
      }
    });

    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        quizForm.reset();
        resultCard.classList.add("d-none");
        quizForm.querySelectorAll("[id^='quizFeedback-']").forEach((el) => {
          el.classList.add("d-none");
          el.textContent = "";
        });
      });
    }
  });
})();
