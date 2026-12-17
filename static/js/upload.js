/* ==========================================================================
   LogTrace Drag-and-Drop File Upload Validation & Submission Feedback
   ========================================================================== */

(function () {
  "use strict";

  const dropzone = document.getElementById("lt-dropzone");
  const fileInput = document.getElementById("logfile");
  const selectedBox = document.getElementById("lt-selected-file");
  const errorBox = document.getElementById("lt-upload-error");
  const form = document.getElementById("lt-upload-form");
  const submitBtn = document.getElementById("lt-upload-submit");

  if (!dropzone || !fileInput) {
    return;
  }

  const maxBytes = parseInt(dropzone.dataset.maxBytes || "16777216", 10);
  const allowedExts = ["log", "txt"];

  function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function showError(msg) {
    if (!errorBox) return;
    errorBox.textContent = msg;
    errorBox.classList.remove("d-none");
  }

  function clearError() {
    if (!errorBox) return;
    errorBox.textContent = "";
    errorBox.classList.add("d-none");
  }

  function inspectFile(file) {
    clearError();
    if (!file) {
      if (selectedBox) selectedBox.classList.add("d-none");
      return false;
    }

    const parts = file.name.split(".");
    const ext = parts.length > 1 ? parts.pop().toLowerCase() : "";
    if (!allowedExts.includes(ext)) {
      showError(`Unsupported extension ".${ext || "none"}". Please upload a .log or .txt file.`);
      if (selectedBox) selectedBox.classList.add("d-none");
      fileInput.value = "";
      return false;
    }

    if (file.size === 0) {
      showError("Selected file is empty (0 bytes).");
      fileInput.value = "";
      return false;
    }

    if (file.size > maxBytes) {
      showError(`File size (${formatSize(file.size)}) exceeds the ${formatSize(maxBytes)} upload limit.`);
      fileInput.value = "";
      return false;
    }

    if (selectedBox) {
      selectedBox.replaceChildren();
      const strong = document.createElement("strong");
      strong.textContent = "Ready: ";
      const nameNode = document.createTextNode(`${file.name} `);
      const sizeSpan = document.createElement("span");
      sizeSpan.className = "text-muted";
      sizeSpan.textContent = `(${formatSize(file.size)})`;
      selectedBox.append(strong, nameNode, sizeSpan);
      selectedBox.classList.remove("d-none");
    }
    return true;
  }

  dropzone.addEventListener("click", () => fileInput.click());

  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.add("is-dragover");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.remove("is-dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    const files = e.dataTransfer ? e.dataTransfer.files : null;
    if (files && files.length > 0) {
      const dt = new DataTransfer();
      dt.items.add(files[0]);
      fileInput.files = dt.files;
      inspectFile(files[0]);
    }
  });

  fileInput.addEventListener("change", () => {
    inspectFile(fileInput.files[0]);
  });

  if (form && submitBtn) {
    form.addEventListener("submit", (e) => {
      if (!fileInput.files || !fileInput.files.length) {
        e.preventDefault();
        showError("Please select or drop a .log or .txt file before running analysis.");
        return;
      }
      submitBtn.disabled = true;
      submitBtn.textContent = "Parsing logs & building timeline...";
    });
  }
})();
