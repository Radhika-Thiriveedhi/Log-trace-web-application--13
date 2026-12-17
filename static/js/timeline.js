/* ==========================================================================
   LogTrace Interactive Incident Timeline & Severity Filter
   ========================================================================== */

(function () {
  "use strict";

  const PALETTE = {
    CRITICAL: "#991B1B",
    ERROR: "#DC2626",
    WARNING: "#D97706",
    INFO: "#2F5D50",
    BG: "#FAF8F4",
    GRID: "#E4DFD5",
    MUTED: "#78716C",
  };

  // Interactive hoverable density canvas on timeline.html
  const canvas = document.getElementById("lt-timeline-canvas");
  const tooltip = document.getElementById("lt-scrubber-tooltip");

  if (canvas && canvas.dataset.buckets) {
    let buckets = [];
    try {
      buckets = JSON.parse(canvas.dataset.buckets);
    } catch (_e) {
      buckets = [];
    }

    let hitBoxes = [];

    function render() {
      if (!buckets.length) return;
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      const width = Math.max(320, rect.width || 680);
      const height = 210;

      canvas.width = width * dpr;
      canvas.height = height * dpr;
      const ctx = canvas.getContext("2d");
      ctx.scale(dpr, dpr);

      const pad = { top: 14, right: 12, bottom: 32, left: 40 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;

      ctx.fillStyle = PALETTE.BG;
      ctx.fillRect(pad.left, pad.top, plotW, plotH);

      const maxTotal = Math.max(
        1,
        ...buckets.map((b) => (b.CRITICAL || 0) + (b.ERROR || 0) + (b.WARNING || 0) + (b.INFO || 0))
      );

      ctx.strokeStyle = PALETTE.GRID;
      ctx.lineWidth = 1;
      ctx.fillStyle = PALETTE.MUTED;
      ctx.font = "11px Consolas, monospace";
      ctx.textAlign = "right";
      for (let i = 0; i <= 3; i++) {
        const y = pad.top + (plotH * i) / 3;
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(pad.left + plotW, y);
        ctx.stroke();
        ctx.fillText(String(Math.round(maxTotal * (1 - i / 3))), pad.left - 6, y + 4);
      }

      const colW = plotW / buckets.length;
      const barW = Math.max(5, Math.min(34, colW * 0.72));
      const order = ["INFO", "WARNING", "ERROR", "CRITICAL"];
      hitBoxes = [];

      buckets.forEach((b, idx) => {
        const x = pad.left + idx * colW + (colW - barW) / 2;
        let yBottom = pad.top + plotH;
        order.forEach((lvl) => {
          const val = b[lvl] || 0;
          if (!val) return;
          const barH = (val / maxTotal) * plotH;
          yBottom -= barH;
          ctx.fillStyle = PALETTE[lvl];
          ctx.fillRect(x, yBottom, barW, barH);
        });
        hitBoxes.push({ x: pad.left + idx * colW, w: colW, bucket: b });
      });

      const step = Math.max(1, Math.ceil(buckets.length / 7));
      ctx.fillStyle = PALETTE.MUTED;
      ctx.textAlign = "center";
      ctx.font = "10.5px Consolas, monospace";
      buckets.forEach((b, idx) => {
        if (idx % step === 0 || idx === buckets.length - 1) {
          ctx.fillText(b.label || "", pad.left + idx * colW + colW / 2, height - 10);
        }
      });
    }

    render();
    window.addEventListener("resize", render);

    if (tooltip) {
      canvas.addEventListener("mousemove", (e) => {
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const found = hitBoxes.find((hb) => mx >= hb.x && mx <= hb.x + hb.w);
        if (!found) {
          tooltip.style.display = "none";
          return;
        }
        const b = found.bucket;
        tooltip.replaceChildren();
        const strong = document.createElement("strong");
        strong.textContent = b.label || "";
        const statsText = document.createTextNode(
          ` · CRIT ${b.CRITICAL || 0} · ERR ${b.ERROR || 0} · WARN ${b.WARNING || 0} · INFO ${b.INFO || 0}`
        );
        tooltip.append(strong, statsText);
        tooltip.style.display = "block";
        tooltip.style.left = `${Math.min(rect.width - 210, Math.max(8, mx - 80))}px`;
        tooltip.style.top = "8px";
      });

      canvas.addEventListener("mouseleave", () => {
        tooltip.style.display = "none";
      });
    }
  }

  // Client-side quick filter pills on timeline stream
  const filterBtns = document.querySelectorAll("[data-tl-filter]");
  const timelineItems = document.querySelectorAll(".lt-tl-item[data-level]");
  if (filterBtns.length && timelineItems.length) {
    filterBtns.forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        const target = btn.getAttribute("data-tl-filter");
        filterBtns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");

        timelineItems.forEach((item) => {
          const lvl = item.getAttribute("data-level");
          const kind = item.getAttribute("data-kind");
          const show =
            target === "ALL" || lvl === target || kind === "MILESTONE";
          item.style.display = show ? "" : "none";
        });
      });
    });
  }
})();
