/* ==========================================================================
   LogTrace Global Interactions & Live Log Explorer
   ========================================================================== */

(function () {
  "use strict";

  function createTextEl(tag, cls, text) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    el.textContent = text == null ? "" : String(text);
    return el;
  }

  // Auto-fade transient success notices
  document.querySelectorAll(".lt-alert[data-autohide='true']").forEach((el) => {
    setTimeout(() => {
      el.style.transition = "opacity 0.35s ease";
      el.style.opacity = "0";
      setTimeout(() => el.remove(), 380);
    }, 6500);
  });

  // Delete confirmation hooks
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const msg = form.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  // Interactive AJAX Log Explorer on analysis.html
  const explorer = document.getElementById("lt-log-explorer");
  if (!explorer) {
    return;
  }

  const apiUrl = explorer.dataset.apiUrl;
  const tbody = document.getElementById("lt-log-tbody");
  const searchInput = document.getElementById("lt-log-search");
  const levelSelect = document.getElementById("lt-log-level");
  const unrecCheck = document.getElementById("lt-log-unrecognized");
  const statusEl = document.getElementById("lt-log-status");
  const pagerEl = document.getElementById("lt-log-pager");
  const filterForm = document.getElementById("lt-log-filter-form");

  let currentPage = parseInt(explorer.dataset.initialPage || "1", 10);
  let debounceTimer = null;

  async function fetchLogs(page) {
    currentPage = page;
    const params = new URLSearchParams({
      level: levelSelect ? levelSelect.value : "ALL",
      q: searchInput ? searchInput.value.trim() : "",
      unrecognized: unrecCheck && unrecCheck.checked ? "1" : "0",
      page: String(page),
      per_page: "100",
    });

    if (statusEl) {
      statusEl.textContent = "Loading entries...";
    }

    try {
      const res = await fetch(`${apiUrl}?${params.toString()}`, {
        headers: { Accept: "application/json" },
      });
      if (!res.ok) throw new Error("Request failed");
      const data = await res.json();
      renderEntries(data);
    } catch (_err) {
      if (statusEl) {
        statusEl.textContent = "Unable to refresh entries dynamically.";
      }
    }
  }

  function renderEntries(data) {
    if (!tbody) return;
    const rows = data.entries || [];

    if (!rows.length) {
      tbody.innerHTML =
        '<tr><td colspan="5" class="text-center py-4 text-muted">No log lines match the active filter.</td></tr>';
    } else {
      tbody.innerHTML = rows
        .map((entry) => {
          const rowCls = entry.is_multiline_continuation
            ? "lt-log-row-cont"
            : entry.is_recognized
            ? ""
            : "lt-log-row-unrec";
          const tsLabel = entry.timestamp_iso || entry.timestamp_raw || "—";
          const compBadge = entry.component
            ? `<span class="text-muted">[${escapeHtml(entry.component)}]</span> `
            : "";
          const unrecBadge = !entry.is_recognized
            ? '<span class="sev-badge sev-UNKNOWN ms-1">UNRECOGNIZED</span>'
            : "";
          return `
            <tr class="${rowCls}">
              <td class="lt-line-num">${entry.line_number}</td>
              <td class="text-nowrap">${escapeHtml(tsLabel)}</td>
              <td><span class="sev-badge sev-${escapeHtml(entry.level)}">${escapeHtml(entry.level)}</span>${unrecBadge}</td>
              <td>${compBadge}${escapeHtml(entry.message)}</td>
            </tr>
          `;
        })
        .join("");
    }

    if (statusEl) {
      statusEl.textContent = `Showing page ${data.page} of ${data.total_pages} (${data.total.toLocaleString()} matching lines)`;
    }

    if (pagerEl) {
      const prevDisabled = data.page <= 1 ? "disabled" : "";
      const nextDisabled = data.page >= data.total_pages ? "disabled" : "";
      pagerEl.innerHTML = `
        <button type="button" class="btn btn-lt-outline btn-sm" data-page="${data.page - 1}" ${prevDisabled}>Previous</button>
        <span class="small text-muted px-2">Page ${data.page} / ${data.total_pages}</span>
        <button type="button" class="btn btn-lt-outline btn-sm" data-page="${data.page + 1}" ${nextDisabled}>Next</button>
      `;
      pagerEl.querySelectorAll("button[data-page]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const target = parseInt(btn.dataset.page, 10);
          if (target >= 1 && target <= data.total_pages) {
            fetchLogs(target);
          }
        });
      });
    }
  }

  if (filterForm) {
    filterForm.addEventListener("submit", (e) => {
      e.preventDefault();
      fetchLogs(1);
    });
  }

  if (levelSelect) {
    levelSelect.addEventListener("change", () => fetchLogs(1));
  }
  if (unrecCheck) {
    unrecCheck.addEventListener("change", () => fetchLogs(1));
  }
  if (searchInput) {
    searchInput.addEventListener("input", () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => fetchLogs(1), 260);
    });
  }
})();
