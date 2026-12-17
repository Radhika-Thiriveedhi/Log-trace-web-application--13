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
        return;
      }
      form.dataset.confirmed = "1";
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
      statusEl.setAttribute("aria-live", "polite");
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

    tbody.replaceChildren();
    if (!rows.length) {
      const emptyTr = document.createElement("tr");
      const emptyTd = createTextEl("td", "text-center py-4 text-muted", "No log lines match the active filter.");
      emptyTd.colSpan = 5;
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    } else {
      const frag = document.createDocumentFragment();
      rows.forEach((entry) => {
        const tr = document.createElement("tr");
        tr.className = entry.is_multiline_continuation
          ? "lt-log-row-cont"
          : entry.is_recognized
          ? ""
          : "lt-log-row-unrec";

        tr.appendChild(createTextEl("td", "lt-line-num", entry.line_number));
        tr.appendChild(createTextEl("td", "text-nowrap", entry.timestamp_iso || entry.timestamp_raw || "—"));

        const lvlTd = document.createElement("td");
        lvlTd.appendChild(createTextEl("span", `sev-badge sev-${entry.level}`, entry.level));
        if (!entry.is_recognized) {
          lvlTd.appendChild(createTextEl("span", "sev-badge sev-UNKNOWN ms-1", "UNRECOGNIZED"));
        }
        tr.appendChild(lvlTd);

        const msgTd = document.createElement("td");
        if (entry.component) {
          msgTd.appendChild(createTextEl("span", "text-muted", `[${entry.component}] `));
        }
        msgTd.appendChild(document.createTextNode(entry.message == null ? "" : String(entry.message)));
        tr.appendChild(msgTd);
        frag.appendChild(tr);
      });
      tbody.appendChild(frag);
    }

    if (statusEl) {
      statusEl.textContent = `Showing page ${data.page} of ${data.total_pages} (${data.total.toLocaleString()} matching lines)`;
    }

    if (pagerEl) {
      pagerEl.replaceChildren();
      const mkBtn = (label, targetPage, disabled) => {
        const b = createTextEl("button", "btn btn-lt-outline btn-sm", label);
        b.type = "button";
        b.disabled = disabled;
        b.addEventListener("click", () => {
          if (!disabled && targetPage >= 1 && targetPage <= data.total_pages) {
            fetchLogs(targetPage);
          }
        });
        return b;
      };
      pagerEl.append(
        mkBtn("Previous", data.page - 1, data.page <= 1),
        createTextEl("span", "small text-muted px-2", `Page ${data.page} / ${data.total_pages}`),
        mkBtn("Next", data.page + 1, data.page >= data.total_pages)
      );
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
