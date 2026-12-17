/* ==========================================================================
   LogTrace Dashboard Visualizations (HTML5 Canvas — Warm Editorial Palette)
   ========================================================================== */

(function () {
  "use strict";

  const PALETTE = {
    CRITICAL: "#991B1B",
    ERROR: "#DC2626",
    WARNING: "#D97706",
    INFO: "#2F5D50",
    DEBUG: "#A8A29E",
    INK: "#1C1917",
    MUTED: "#78716C",
    GRID: "#E4DFD5",
    BG: "#FAF8F4",
  };

  function drawStackedBucketsChart(canvas, buckets) {
    if (!canvas || !buckets || !buckets.length) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const width = Math.max(320, rect.width || 620);
    const height = 240;

    canvas.width = width * dpr;
    canvas.height = height * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const pad = { top: 18, right: 14, bottom: 34, left: 42 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    ctx.fillStyle = PALETTE.BG;
    ctx.fillRect(pad.left, pad.top, plotW, plotH);

    const totals = buckets.map(
      (b) => (b.CRITICAL || 0) + (b.ERROR || 0) + (b.WARNING || 0) + (b.INFO || 0)
    );
    const maxVal = Math.max(1, ...totals);

    // Horizontal gridlines
    ctx.strokeStyle = PALETTE.GRID;
    ctx.lineWidth = 1;
    ctx.fillStyle = PALETTE.MUTED;
    ctx.font = "11px Consolas, monospace";
    ctx.textAlign = "right";
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + plotW, y);
      ctx.stroke();

      const val = Math.round(maxVal * (1 - i / 4));
      ctx.fillText(String(val), pad.left - 6, y + 4);
    }

    const colW = plotW / buckets.length;
    const barW = Math.max(4, Math.min(32, colW * 0.68));
    const series = ["INFO", "WARNING", "ERROR", "CRITICAL"];

    buckets.forEach((b, idx) => {
      const x = pad.left + idx * colW + (colW - barW) / 2;
      let yBottom = pad.top + plotH;

      series.forEach((lvl) => {
        const val = b[lvl] || 0;
        if (!val) return;
        const barH = (val / maxVal) * plotH;
        yBottom -= barH;
        ctx.fillStyle = PALETTE[lvl];
        ctx.fillRect(x, yBottom, barW, barH);
      });
    });

    // Sparse x-axis labels
    const step = Math.max(1, Math.ceil(buckets.length / 6));
    ctx.fillStyle = PALETTE.MUTED;
    ctx.textAlign = "center";
    ctx.font = "10.5px Consolas, monospace";
    buckets.forEach((b, idx) => {
      if (idx % step === 0 || idx === buckets.length - 1) {
        const cx = pad.left + idx * colW + colW / 2;
        ctx.fillText(b.label || "", cx, height - 12);
      }
    });
  }

  const chartEl = document.getElementById("lt-dashboard-chart");
  if (chartEl && chartEl.dataset.buckets) {
    try {
      const buckets = JSON.parse(chartEl.dataset.buckets);
      drawStackedBucketsChart(chartEl, buckets);
      window.addEventListener("resize", () => drawStackedBucketsChart(chartEl, buckets));
    } catch (_err) {
      // No-op if JSON payload is absent
    }
  }
})();
