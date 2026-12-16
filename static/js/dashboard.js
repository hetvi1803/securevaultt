/**
 * SecureVault Dashboard & Security Health Report Charts (Chart.js)
 */
(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    if (typeof Chart === "undefined") return;

    Chart.defaults.color = "#94a3b8";
    Chart.defaults.borderColor = "rgba(148, 163, 184, 0.14)";
    Chart.defaults.font.family = "'Inter', system-ui, sans-serif";

    const strengthCanvas = document.getElementById("strengthDistChart");
    if (strengthCanvas) {
      const strong = parseInt(strengthCanvas.dataset.strong || "0", 10);
      const moderate = parseInt(strengthCanvas.dataset.moderate || "0", 10);
      const weak = parseInt(strengthCanvas.dataset.weak || "0", 10);

      new Chart(strengthCanvas, {
        type: "doughnut",
        data: {
          labels: ["Strong (75-100)", "Moderate (50-74)", "Weak (<50)"],
          datasets: [
            {
              data: [strong, moderate, weak],
              backgroundColor: ["#00ff88", "#fbbf24", "#ff4d6d"],
              borderColor: "#0c1629",
              borderWidth: 3,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "68%",
          plugins: {
            legend: { position: "bottom", labels: { padding: 16 } },
          },
        },
      });
    }

    const categoryCanvas = document.getElementById("categoryChart");
    if (categoryCanvas) {
      let categories = {};
      try {
        categories = JSON.parse(categoryCanvas.dataset.categories || "{}");
      } catch (_) {
        categories = {};
      }
      const labels = Object.keys(categories);
      const counts = Object.values(categories);

      new Chart(categoryCanvas, {
        type: "bar",
        data: {
          labels: labels.length ? labels : ["No Entries"],
          datasets: [
            {
              label: "Encrypted Credentials",
              data: counts.length ? counts : [0],
              backgroundColor: "rgba(0, 212, 255, 0.65)",
              borderColor: "#00d4ff",
              borderWidth: 1.5,
              borderRadius: 8,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            y: { beginAtZero: true, ticks: { precision: 0 } },
          },
        },
      });
    }

    const radarCanvas = document.getElementById("healthRadarChart");
    if (radarCanvas) {
      let metrics = {};
      try {
        metrics = JSON.parse(radarCanvas.dataset.metrics || "{}");
      } catch (_) {
        metrics = {};
      }
      new Chart(radarCanvas, {
        type: "radar",
        data: {
          labels: ["Length", "Diversity", "Uniqueness", "Freshness", "HTTPS Hygiene"],
          datasets: [
            {
              label: "Security Posture (%)",
              data: [
                metrics.length || 0,
                metrics.diversity || 0,
                metrics.uniqueness || 0,
                metrics.freshness || 0,
                metrics.https_hygiene || 0,
              ],
              backgroundColor: "rgba(0, 255, 136, 0.18)",
              borderColor: "#00ff88",
              pointBackgroundColor: "#00ff88",
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            r: {
              min: 0,
              max: 100,
              ticks: { stepSize: 25, backdropColor: "transparent" },
              grid: { color: "rgba(148, 163, 184, 0.15)" },
              angleLines: { color: "rgba(148, 163, 184, 0.15)" },
            },
          },
        },
      });
    }
  });
})();
