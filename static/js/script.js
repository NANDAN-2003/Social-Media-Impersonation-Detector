document.addEventListener("DOMContentLoaded", () => {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  const showToast = (message) => {
    const stack = document.getElementById("toast-stack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3200);
  };

  const escapeHtml = (str) =>
    String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  // =========================================================================
  // 1. Sidebar Collapse, Mobile Drawer, Notifications & Theme Toggle
  // =========================================================================
  const collapseBtn = document.getElementById("sidebar-collapse-btn");
  if (localStorage.getItem("sentinel_sidebar_collapsed") === "1") {
    document.body.classList.add("sidebar-collapsed");
  }
  if (collapseBtn) {
    collapseBtn.addEventListener("click", () => {
      document.body.classList.toggle("sidebar-collapsed");
      localStorage.setItem(
        "sentinel_sidebar_collapsed",
        document.body.classList.contains("sidebar-collapsed") ? "1" : "0"
      );
    });
  }

  const mobileMenuBtn = document.getElementById("mobile-menu-btn");
  if (mobileMenuBtn) {
    mobileMenuBtn.addEventListener("click", () => {
      document.body.classList.toggle("mobile-nav-open");
    });
  }

  const notifBtn = document.getElementById("notif-btn");
  const notifMenu = document.getElementById("notif-menu");
  if (notifBtn && notifMenu) {
    notifBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = notifMenu.hidden;
      notifMenu.hidden = !willOpen;
      notifBtn.setAttribute("aria-expanded", String(willOpen));
    });
    document.addEventListener("click", (e) => {
      if (!notifMenu.hidden && !notifMenu.contains(e.target) && e.target !== notifBtn) {
        notifMenu.hidden = true;
        notifBtn.setAttribute("aria-expanded", "false");
      }
    });
  }

  const themeBtn = document.getElementById("theme-toggle-btn");
  if (themeBtn) {
    themeBtn.addEventListener("click", async () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      const next = current === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("sentinel_theme", next);
      try {
        await fetch("/api/theme", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
          body: JSON.stringify({ theme: next }),
        });
      } catch (_err) {
        // Non-fatal
      }
      showToast(`Switched to ${next} theme`);
    });
  }

  // =========================================================================
  // 2. Investigation Form: Mode Selection & Drag-and-Drop Upload
  // =========================================================================
  const modeCards = document.querySelectorAll(".mode-card[data-mode]");
  const modeInput = document.getElementById("detection_mode");
  const modeDesc = document.getElementById("mode-description");
  const groupName = document.getElementById("group-name");
  const groupUsername = document.getElementById("group-username");
  const groupBio = document.getElementById("group-bio");
  const groupImage = document.getElementById("group-image");
  const nameInput = document.getElementById("name");
  const usernameInput = document.getElementById("username");
  const imageInput = document.getElementById("image");
  const imageUrlInput = document.getElementById("reference_image_url");
  const reqName = document.getElementById("req-name");
  const reqUsername = document.getElementById("req-username");
  const reqImage = document.getElementById("req-image");
  const manualPanel = document.getElementById("manual-panel");

  const modeDescriptions = {
    name_only:
      "Name-Based Search: Searches and evaluates exact, partial, abbreviated, and fuzzy name/handle variations without requiring an image.",
    image_only:
      "Image-Based Search: Evaluates reference images via exact hashes, perceptual crop/resize matching, and optional facial similarity.",
    combined:
      "Name + Image Search: Evaluates both identity text and image indicators independently, prioritizing profiles matching both.",
    username_only:
      "Username Search: Focuses strictly on lookalike handles, homoglyph substitutions, and impersonation modifiers.",
    advanced:
      "Advanced Custom Mode: All indicators unlocked with custom strategy, thresholds, and scoring weights.",
  };

  const applyMode = (mode) => {
    if (!modeInput) return;
    modeInput.value = mode;
    modeCards.forEach((card) => {
      card.classList.toggle("active", card.getAttribute("data-mode") === mode);
    });
    if (modeDesc) modeDesc.textContent = modeDescriptions[mode] || modeDescriptions.combined;

    const showName = mode !== "image_only" && mode !== "username_only";
    const showUsername = mode !== "image_only";
    const showBio = mode !== "image_only";
    const showImage = mode !== "name_only" && mode !== "username_only";

    if (groupName) groupName.hidden = !showName;
    if (groupUsername) groupUsername.hidden = !showUsername;
    if (groupBio) groupBio.hidden = !showBio;
    if (groupImage) groupImage.hidden = !showImage;

    if (mode === "image_only" && manualPanel) {
      manualPanel.open = true;
    }

    if (nameInput) nameInput.required = mode === "name_only" || mode === "combined";
    if (usernameInput) usernameInput.required = mode === "username_only";
    if (imageInput) {
      const hasUrl = imageUrlInput && imageUrlInput.value.trim().length > 0;
      const hasFile = imageInput.files && imageInput.files.length > 0;
      imageInput.required = (mode === "image_only" || mode === "combined") && !hasUrl && !hasFile;
    }

    if (reqName) reqName.textContent = mode === "name_only" || mode === "combined" ? "*" : "";
    if (reqUsername) reqUsername.textContent = mode === "username_only" ? "*" : "";
    if (reqImage) reqImage.textContent = mode === "image_only" || mode === "combined" ? "*" : "";
  };

  if (modeCards.length > 0 && modeInput) {
    modeCards.forEach((card) => {
      card.addEventListener("click", () => applyMode(card.getAttribute("data-mode")));
    });
    if (imageUrlInput) {
      imageUrlInput.addEventListener("input", () => applyMode(modeInput.value));
    }
    applyMode(modeInput.value || "combined");
  }

  // Drag & Drop Reference Image Upload
  const dropzone = document.getElementById("ref-dropzone");
  const browseBtn = document.getElementById("browse-ref-btn");
  const replaceBtn = document.getElementById("replace-ref-btn");
  const removeBtn = document.getElementById("remove-ref-btn");
  const previewBox = document.getElementById("ref-preview-box");
  const previewImg = document.getElementById("ref-preview-img");
  const fileNameEl = document.getElementById("ref-file-name");
  const fileMetaEl = document.getElementById("ref-file-meta");
  const uploadErrEl = document.getElementById("ref-upload-error");

  const showUploadError = (msg) => {
    if (!uploadErrEl) return;
    uploadErrEl.textContent = msg;
    uploadErrEl.hidden = !msg;
  };

  const clearRefFile = () => {
    if (imageInput) imageInput.value = "";
    if (previewBox) previewBox.hidden = true;
    if (previewImg) previewImg.src = "";
    showUploadError("");
    if (modeInput) applyMode(modeInput.value);
  };

  const handleRefFile = (file) => {
    if (!file) return;
    const validTypes = ["image/png", "image/jpeg", "image/webp"];
    const maxMbMeta = document.querySelector('meta[name="max-upload-mb"]');
    const maxMb = maxMbMeta ? parseInt(maxMbMeta.getAttribute("content") || "5", 10) || 5 : 5;
    const maxBytes = maxMb * 1024 * 1024;
    if (!validTypes.includes(file.type)) {
      clearRefFile();
      showUploadError("Unsupported file type. Please choose a PNG, JPG, or WEBP image.");
      return;
    }
    if (file.size > maxBytes) {
      clearRefFile();
      showUploadError(`File exceeds the ${maxMb} MB upload limit.`);
      return;
    }
    showUploadError("");
    const reader = new FileReader();
    reader.onload = (ev) => {
      if (previewImg) previewImg.src = ev.target.result;
      if (fileNameEl) fileNameEl.textContent = file.name;
      if (fileMetaEl) fileMetaEl.textContent = `${(file.size / 1024).toFixed(1)} KB · ${file.type}`;
      if (previewBox) previewBox.hidden = false;
    };
    reader.readAsDataURL(file);
    if (modeInput) applyMode(modeInput.value);
  };

  if (dropzone && imageInput) {
    if (browseBtn) browseBtn.addEventListener("click", () => imageInput.click());
    if (replaceBtn) replaceBtn.addEventListener("click", () => imageInput.click());
    if (removeBtn) removeBtn.addEventListener("click", clearRefFile);

    imageInput.addEventListener("change", () => {
      if (imageInput.files && imageInput.files[0]) {
        handleRefFile(imageInput.files[0]);
      }
    });

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files[0]) {
        const dt = new DataTransfer();
        dt.items.add(files[0]);
        imageInput.files = dt.files;
        handleRefFile(files[0]);
      }
    });
  }

  const form = document.getElementById("impersonation-form");
  const submitBtn = document.getElementById("submit-btn");
  if (form && submitBtn) {
    form.addEventListener("submit", () => {
      submitBtn.disabled = true;
      submitBtn.textContent = "Starting Investigation...";
    });
  }

  // =========================================================================
  // 3. Honest Scan Progress Polling
  // =========================================================================
  const pollCard = document.querySelector("[data-poll-url]");
  if (pollCard) {
    const pollUrl = pollCard.getAttribute("data-poll-url");
    const msgEl = document.getElementById("job-message");
    const progEl = document.getElementById("job-progress");
    const barEl = document.getElementById("progress-bar");
    const statusBadge = document.getElementById("job-status-badge");
    const stageSearch = document.getElementById("stage-search");
    const stageAnalyze = document.getElementById("stage-analyze");

    const poll = async () => {
      try {
        const res = await fetch(pollUrl, { headers: { Accept: "application/json" } });
        if (!res.ok) return;
        const data = await res.json();
        if (msgEl && data.message) msgEl.textContent = data.message;
        if (statusBadge && data.status) statusBadge.textContent = data.status.toUpperCase();
        if (data.status === "analyzing") {
          if (stageSearch) {
            stageSearch.className = "badge badge-nomatch";
            stageSearch.textContent = "Done";
          }
          if (stageAnalyze) {
            stageAnalyze.className = "badge badge-weak";
            stageAnalyze.textContent = "Active";
          }
        }
        if (barEl && data.total > 0) {
          barEl.classList.remove("indeterminate");
          const pct = Math.max(5, Math.min(100, Math.round((data.processed / data.total) * 100)));
          barEl.style.width = `${pct}%`;
          if (progEl) progEl.textContent = `Processed ${data.processed} of ${data.total} candidate profile(s)`;
        }
        if (data.status === "completed" || data.status === "failed") {
          window.location.href = data.redirect_url;
          return;
        }
      } catch (_err) {
        // Retry cleanly
      }
      setTimeout(poll, 1100);
    };
    setTimeout(poll, 600);
  }

  // =========================================================================
  // 4. Dashboard & History Tables (Search, Filter, Sort, Pagination, Delete)
  // =========================================================================
  document.querySelectorAll("[data-table-container]").forEach((container) => {
    const table = container.querySelector("table");
    if (!table) return;
    const tbody = table.querySelector("tbody");
    const allRows = Array.from(tbody.querySelectorAll("tr"));
    const searchEl = container.querySelector("[data-table-search]");
    const modeEl = container.querySelector("[data-table-filter-mode]");
    const platEl = container.querySelector("[data-table-filter-platform]");
    const statusEl = container.querySelector("[data-table-filter-status]");
    const pagerEl = container.querySelector("[data-table-pager]");
    const pageSize = parseInt(table.getAttribute("data-paginated") || "10", 10);
    let currentPage = 1;
    let sortDir = {};

    const render = () => {
      const q = (searchEl ? searchEl.value : "").trim().toLowerCase();
      const modeVal = modeEl ? modeEl.value : "";
      const platVal = platEl ? platEl.value : "";
      const statusVal = statusEl ? statusEl.value : "";

      const filtered = allRows.filter((row) => {
        if (row.dataset.deleted === "1") return false;
        const textMatch = !q || row.textContent.toLowerCase().includes(q);
        const modeMatch = !modeVal || row.getAttribute("data-mode") === modeVal;
        const platMatch = !platVal || (row.getAttribute("data-platforms") || "").includes(platVal);
        const statusMatch = !statusVal || row.getAttribute("data-status") === statusVal;
        return textMatch && modeMatch && platMatch && statusMatch;
      });

      const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
      if (currentPage > totalPages) currentPage = totalPages;
      const start = (currentPage - 1) * pageSize;
      const visibleSet = new Set(filtered.slice(start, start + pageSize));

      allRows.forEach((row) => {
        row.style.display = visibleSet.has(row) ? "" : "none";
      });

      if (pagerEl) {
        pagerEl.innerHTML = "";
        if (totalPages > 1) {
          for (let p = 1; p <= totalPages; p++) {
            const b = document.createElement("button");
            b.type = "button";
            b.className = `btn btn-sm ${p === currentPage ? "btn-primary" : "btn-secondary"}`;
            b.textContent = String(p);
            b.addEventListener("click", () => {
              currentPage = p;
              render();
            });
            pagerEl.appendChild(b);
          }
        }
      }
    };

    [searchEl, modeEl, platEl, statusEl].forEach((ctrl) => {
      if (ctrl) {
        ctrl.addEventListener("input", () => {
          currentPage = 1;
          render();
        });
      }
    });

    table.querySelectorAll("th[data-sort-col]").forEach((th) => {
      th.addEventListener("click", () => {
        const idx = parseInt(th.getAttribute("data-sort-col"), 10);
        const asc = !sortDir[idx];
        sortDir[idx] = asc;
        allRows.sort((a, b) => {
          const av = (a.children[idx]?.textContent || "").trim();
          const bv = (b.children[idx]?.textContent || "").trim();
          return asc ? av.localeCompare(bv, undefined, { numeric: true }) : bv.localeCompare(av, undefined, { numeric: true });
        });
        allRows.forEach((r) => tbody.appendChild(r));
        render();
      });
    });

    render();
  });

  // Delete Investigation Modal
  const delModal = document.getElementById("delete-modal");
  const delMsg = document.getElementById("delete-modal-msg");
  const delCancel = document.getElementById("delete-cancel-btn");
  const delConfirm = document.getElementById("delete-confirm-btn");
  let pendingDeleteId = null;

  document.querySelectorAll("[data-delete-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      pendingDeleteId = btn.getAttribute("data-delete-job");
      const name = btn.getAttribute("data-delete-name") || pendingDeleteId;
      if (delMsg) delMsg.textContent = `Remove investigation "${name}" (#${pendingDeleteId}) from history? This cannot be undone.`;
      if (delModal) delModal.hidden = false;
    });
  });

  if (delCancel && delModal) {
    delCancel.addEventListener("click", () => {
      delModal.hidden = true;
      pendingDeleteId = null;
    });
  }

  if (delConfirm && delModal) {
    delConfirm.addEventListener("click", async () => {
      if (!pendingDeleteId) return;
      try {
        const res = await fetch(`/api/scan/${pendingDeleteId}/delete`, {
          method: "POST",
          headers: { "X-CSRFToken": csrfToken },
        });
        if (res.ok) {
          const row = document.querySelector(`tr[data-job-row="${pendingDeleteId}"]`);
          if (row) {
            row.dataset.deleted = "1";
            row.style.display = "none";
          }
          showToast(`Deleted investigation #${pendingDeleteId}`);
        }
      } finally {
        delModal.hidden = true;
        pendingDeleteId = null;
      }
    });
  }

  // =========================================================================
  // 5. Results Dashboard: Filters, Review Actions & Candidate Detail Modal
  // =========================================================================
  const pageWrap = document.querySelector("[data-job-id]");
  const resultsSearch = document.getElementById("results-search");
  const filterBtns = document.querySelectorAll(".filter-btn");
  const candCards = document.querySelectorAll(".candidate-card");
  let activeLabelFilter = "all";

  const applyResultFilters = () => {
    const q = (resultsSearch ? resultsSearch.value : "").trim().toLowerCase();
    candCards.forEach((card) => {
      const lbl = card.getAttribute("data-label");
      const text = card.getAttribute("data-search-text") || "";
      const labelOk = activeLabelFilter === "all" || lbl === activeLabelFilter;
      const textOk = !q || text.includes(q);
      card.style.display = labelOk && textOk ? "" : "none";
    });
  };

  if (filterBtns.length > 0) {
    filterBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeLabelFilter = btn.getAttribute("data-filter");
        filterBtns.forEach((b) => b.classList.toggle("active", b === btn));
        applyResultFilters();
      });
    });
  }
  if (resultsSearch) {
    resultsSearch.addEventListener("input", applyResultFilters);
  }

  const updateCardReviewUI = (card, data) => {
    card.setAttribute("data-review", data.review_status);
    const badge = card.querySelector("[data-review-badge]");
    if (badge) {
      const cls =
        data.review_status === "suspected"
          ? "badge-strong"
          : data.review_status === "legitimate"
          ? "badge-nomatch"
          : "badge-neutral";
      badge.className = `badge ${cls}`;
      badge.textContent =
        data.review_status === "suspected"
          ? "Suspected Impersonation"
          : data.review_status === "legitimate"
          ? "Legitimate"
          : data.review_status.charAt(0).toUpperCase() + data.review_status.slice(1);
    }
    const payloadScript = card.querySelector(".cand-json-payload");
    if (payloadScript) {
      try {
        const obj = JSON.parse(payloadScript.textContent);
        obj.review_status = data.review_status;
        if (typeof data.analyst_notes === "string") obj.analyst_notes = data.analyst_notes;
        payloadScript.textContent = JSON.stringify(obj);
      } catch (_err) {
        // ignore
      }
    }
    const sumSus = document.getElementById("sum-suspected");
    if (sumSus && data.summary) {
      sumSus.textContent = data.summary.suspected;
    }
  };

  const sendReviewUpdate = async (jobId, candidateId, payload) => {
    const res = await fetch(`/api/scan/${jobId}/review`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRFToken": csrfToken,
      },
      body: JSON.stringify({ candidate_id: candidateId, ...payload }),
    });
    if (!res.ok) return null;
    return res.json();
  };

  if (pageWrap) {
    const jobId = pageWrap.getAttribute("data-job-id");

    document.querySelectorAll("[data-review-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const card = btn.closest(".candidate-card");
        if (!card) return;
        const candidateId = card.getAttribute("data-candidate-id");
        const reviewStatus = btn.getAttribute("data-review-action");
        const data = await sendReviewUpdate(jobId, candidateId, { review_status: reviewStatus });
        if (data) {
          updateCardReviewUI(card, data);
          showToast(`Marked candidate as ${reviewStatus}`);
        }
      });
    });

    // Candidate Detail Modal
    const modal = document.getElementById("candidate-modal");
    const modalTitle = document.getElementById("modal-cand-title");
    const modalSub = document.getElementById("modal-cand-sub");
    const modalBody = document.getElementById("modal-cand-body");
    const modalNotes = document.getElementById("modal-analyst-notes");
    const modalSaveNotes = document.getElementById("modal-save-notes-btn");
    const modalClose = document.getElementById("modal-close-btn");
    let activeCard = null;
    let activeCandId = null;

    const closeModal = () => {
      if (modal) modal.hidden = true;
      activeCard = null;
      activeCandId = null;
    };

    if (modalClose) modalClose.addEventListener("click", closeModal);
    if (modal) {
      modal.addEventListener("click", (e) => {
        if (e.target === modal) closeModal();
      });
    }
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeModal();
        if (delModal) delModal.hidden = true;
        document.body.classList.remove("mobile-nav-open");
      }
    });

    const renderModalBody = (c) => {
      modalTitle.textContent = c.display_name || c.handle || "Candidate Profile";
      modalSub.textContent = `${c.platform} · ${c.handle ? "@" + c.handle : "Direct Upload"} · Method: ${c.detection_method}`;
      if (modalNotes) modalNotes.value = c.analyst_notes || "";

      const reasonsHtml = (c.reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("");
      const cautionsHtml = (c.cautions || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("");
      const urlHtml = c.url
        ? `<a href="${escapeHtml(c.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(c.url)}</a>`
        : "Direct Uploaded Image Comparison";

      modalBody.innerHTML = `
        <div style="display:flex; gap:14px; align-items:center; margin-bottom:14px;">
          ${c.scraped_image_b64 ? `<img src="data:image/jpeg;base64,${c.scraped_image_b64}" class="cand-avatar" alt="Avatar">` : ""}
          <div>
            <span class="badge badge-violet">${escapeHtml(c.candidate_label)}</span>
            <span class="badge badge-neutral">Data: ${escapeHtml(c.scrape_status)}</span>
            <div style="margin-top:6px; font-size:0.86rem; word-break:break-all;">${urlHtml}</div>
          </div>
        </div>
        ${c.search_snippet ? `<p style="font-size:0.86rem; color:var(--text-secondary);"><strong>Bio / Snippet:</strong> ${escapeHtml(c.search_snippet)}</p>` : ""}
        <div class="meter-row" style="margin-bottom:12px;">
          <div class="meter-box"><div class="meter-label"><span>Name Match</span><strong>${c.display_name_score ?? "N/A"}%</strong></div></div>
          <div class="meter-box"><div class="meter-label"><span>Username Match</span><strong>${c.username_score ?? "N/A"}%</strong></div></div>
          <div class="meter-box"><div class="meter-label"><span>Image Match</span><strong>${c.image_match_score ?? "N/A"}%</strong></div></div>
          <div class="meter-box"><div class="meter-label"><span>Facial Similarity</span><strong>${c.facial_similarity_score ?? "N/A"}%</strong></div></div>
        </div>
        <div style="font-size:0.86rem;"><strong>Evidence Explanation:</strong><ul>${reasonsHtml}</ul></div>
        <div style="font-size:0.82rem; color:var(--text-muted);"><strong>Limitations &amp; Notes:</strong><ul>${cautionsHtml}</ul></div>
        ${c.reporting_url ? `<div class="alert alert-info" style="margin-bottom:0;"><a href="${escapeHtml(c.reporting_url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(c.reporting_label)}</a> — ${escapeHtml(c.reporting_instructions)}</div>` : ""}
      `;
    };

    document.querySelectorAll("[data-open-detail]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const card = btn.closest(".candidate-card");
        const payloadEl = card ? card.querySelector(".cand-json-payload") : null;
        if (!card || !payloadEl || !modal) return;
        const c = JSON.parse(payloadEl.textContent);
        activeCard = card;
        activeCandId = c.candidate_id;
        renderModalBody(c);
        modal.hidden = false;
        modalClose.focus();
      });
    });

    if (modalSaveNotes) {
      modalSaveNotes.addEventListener("click", async () => {
        if (!activeCandId || !activeCard) return;
        const data = await sendReviewUpdate(jobId, activeCandId, {
          analyst_notes: modalNotes ? modalNotes.value : "",
        });
        if (data) {
          updateCardReviewUI(activeCard, data);
          showToast("Analyst notes saved");
        }
      });
    }

    document.querySelectorAll("[data-modal-review]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!activeCandId || !activeCard) return;
        const reviewStatus = btn.getAttribute("data-modal-review");
        const data = await sendReviewUpdate(jobId, activeCandId, {
          review_status: reviewStatus,
          analyst_notes: modalNotes ? modalNotes.value : "",
        });
        if (data) {
          updateCardReviewUI(activeCard, data);
          showToast(`Updated review status to ${reviewStatus}`);
        }
      });
    });
  }
});
