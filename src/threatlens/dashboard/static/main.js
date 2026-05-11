/* ThreatLens — Dashboard JS */

// ── Toast notifications ────────────────────────────────────────────────────────
(function () {
  const container = document.createElement("div");
  container.id = "toast-container";
  container.setAttribute("aria-live", "polite");
  document.addEventListener("DOMContentLoaded", () => document.body.appendChild(container));

  window.showToast = function (message, type = "info") {
    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.textContent = message;

    const close = document.createElement("button");
    close.className = "toast-close";
    close.textContent = "✕";
    close.setAttribute("aria-label", "Dismiss");
    close.addEventListener("click", () => dismiss(toast));
    toast.appendChild(close);

    container.appendChild(toast);
    requestAnimationFrame(() => toast.classList.add("toast-visible"));

    const timer = setTimeout(() => dismiss(toast), 5000);
    toast._timer = timer;
  };

  function dismiss(toast) {
    clearTimeout(toast._timer);
    toast.classList.remove("toast-visible");
    toast.classList.add("toast-hiding");
    toast.addEventListener("transitionend", () => toast.remove(), { once: true });
  }
})();

// ── Cycling loading status messages ───────────────────────────────────────────
const _STATUS_MESSAGES = [
  "Extracting IOCs…",
  "Mapping ATT&CK techniques…",
  "Running AI analysis…",
  "Building threat report…",
];
let _statusTimer = null;
let _statusIdx   = 0;

function startStatusCycling() {
  const el = document.getElementById("loading-status");
  if (!el) return;
  _statusIdx = 0;
  el.textContent = _STATUS_MESSAGES[0];
  _statusTimer = setInterval(() => {
    _statusIdx = (_statusIdx + 1) % _STATUS_MESSAGES.length;
    el.textContent = _STATUS_MESSAGES[_statusIdx];
  }, 4000);
}

function stopStatusCycling() {
  if (_statusTimer) { clearInterval(_statusTimer); _statusTimer = null; }
  const el = document.getElementById("loading-status");
  if (el) el.textContent = _STATUS_MESSAGES[0];
}

// ── Counter animation ──────────────────────────────────────────────────────────
function animateCounters() {
  document.querySelectorAll("[data-count]").forEach(el => {
    const target = parseInt(el.dataset.count, 10);
    if (isNaN(target) || target === 0) { el.textContent = "0"; return; }
    const duration = 1200;
    const stepMs   = 16;
    const steps    = duration / stepMs;
    let current    = 0;
    const inc      = target / steps;
    const timer    = setInterval(() => {
      current = Math.min(current + inc, target);
      el.textContent = Math.floor(current).toLocaleString();
      if (current >= target) clearInterval(timer);
    }, stepMs);
  });
}

// ── Relative timestamps ────────────────────────────────────────────────────────
function relativeTime(isoString) {
  const date   = new Date(isoString);
  const now    = new Date();
  const diffMs = now - date;
  const diffS  = Math.floor(diffMs / 1000);
  const diffM  = Math.floor(diffS / 60);
  const diffH  = Math.floor(diffM / 60);
  const diffD  = Math.floor(diffH / 24);
  if (diffD > 30)  return date.toLocaleDateString();
  if (diffD > 1)   return `${diffD} days ago`;
  if (diffD === 1) return "yesterday";
  if (diffH >= 1)  return `${diffH}h ago`;
  if (diffM >= 1)  return `${diffM}m ago`;
  return "just now";
}

function initRelativeTimes() {
  document.querySelectorAll("[data-ts]").forEach(el => {
    try { el.textContent = relativeTime(el.dataset.ts); } catch (_) {}
  });
}

// ── Copy to clipboard ──────────────────────────────────────────────────────────
window.copyCode = function (btn, targetId) {
  const el   = document.getElementById(targetId);
  const text = el ? el.textContent : btn.dataset.copy || "";
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    btn.classList.add("copied");
    setTimeout(() => { btn.textContent = orig; btn.classList.remove("copied"); }, 2000);
  }).catch(() => {
    const orig = btn.textContent;
    btn.textContent = "Failed";
    setTimeout(() => { btn.textContent = orig; }, 1500);
  });
};

// ── Animated technique bars ────────────────────────────────────────────────────
function animateBars() {
  document.querySelectorAll(".tech-bar-fill[data-width]").forEach(el => {
    requestAnimationFrame(() => {
      setTimeout(() => { el.style.width = el.dataset.width + "%"; }, 150);
    });
  });
}

// ── Mobile nav toggle ──────────────────────────────────────────────────────────
function initMobileMenu() {
  const btn = document.getElementById("mobile-menu-btn");
  const nav = document.getElementById("site-nav");
  if (!btn || !nav) return;
  btn.addEventListener("click", () => {
    const open = nav.classList.toggle("open");
    btn.setAttribute("aria-expanded", open);
  });
  document.addEventListener("click", e => {
    if (!nav.contains(e.target) && !btn.contains(e.target)) {
      nav.classList.remove("open");
      btn.setAttribute("aria-expanded", "false");
    }
  });
}

// ── Search bar clear ───────────────────────────────────────────────────────────
function initSearch() {
  const input = document.querySelector(".search-input");
  const clear = document.querySelector(".search-clear");
  if (!input || !clear) return;
  input.addEventListener("input", () => {
    clear.style.display = input.value ? "flex" : "none";
  });
  clear.addEventListener("click", () => {
    input.value = "";
    input.focus();
    clear.style.display = "none";
  });
}

// ── Init ───────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  animateCounters();
  initRelativeTimes();
  animateBars();
  initMobileMenu();
  initSearch();
});

// ── HTMX event hooks ──────────────────────────────────────────────────────────
document.addEventListener("htmx:beforeRequest", () => {
  startStatusCycling();
});

document.addEventListener("htmx:afterSwap", (e) => {
  stopStatusCycling();
  initRelativeTimes();
  animateCounters();
  animateBars();

  const target = e.detail && e.detail.target;
  if (target && target.id === "results") {
    const hasError = target.querySelector(".error-card, .error-msg");
    if (hasError) {
      const msg = hasError.querySelector("p");
      showToast(msg ? msg.textContent.slice(0, 120) : "Feed returned an error.", "error");
    } else {
      showToast("Analysis complete — report saved.", "success");
    }
    // Scroll to results so user sees the output
    target.scrollIntoView({ behavior: "smooth", block: "start" });
  }
});

document.addEventListener("htmx:responseError", (e) => {
  stopStatusCycling();
  const status = e.detail && e.detail.xhr && e.detail.xhr.status;
  showToast(`Request failed (HTTP ${status || "?"})`, "error");
});

document.addEventListener("htmx:sendError", () => {
  stopStatusCycling();
  showToast("Network error — could not reach server.", "error");
});
