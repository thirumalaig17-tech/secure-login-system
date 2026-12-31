// Client-side UX helpers (CSP-safe: zero inline scripts)

document.addEventListener("DOMContentLoaded", () => {
  // 1. Toggle password visibility buttons
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      btn.textContent = isPassword ? "Hide" : "Show";
    });
  });

  // 2. Live password strength meter on registration & password change
  const pwInput = document.querySelector("[data-strength-input]");
  if (pwInput) {
    const fill = document.getElementById("strength-fill");
    const label = document.getElementById("strength-label");
    const reqEls = {
      length: document.getElementById("req-length"),
      upper: document.getElementById("req-upper"),
      lower: document.getElementById("req-lower"),
      digit: document.getElementById("req-digit"),
      symbol: document.getElementById("req-symbol"),
    };

    const evaluate = () => {
      const val = pwInput.value || "";
      const checks = {
        length: val.length >= 8,
        upper: /[A-Z]/.test(val),
        lower: /[a-z]/.test(val),
        digit: /\d/.test(val),
        symbol: /[^A-Za-z0-9]/.test(val),
      };
      let score = 0;
      Object.entries(checks).forEach(([key, ok]) => {
        if (ok) score += 1;
        if (reqEls[key]) reqEls[key].classList.toggle("met", ok);
      });
      if (val.length >= 12) score += 1;

      const pct = Math.round((score / 6) * 100);
      if (fill) {
        fill.style.width = val ? `${pct}%` : "0%";
        if (score <= 2) fill.style.background = "#ef4444";
        else if (score <= 4) fill.style.background = "#f59e0b";
        else fill.style.background = "#10b981";
      }
      if (label) {
        if (!val) label.textContent = "Password strength: not entered";
        else if (score <= 2) label.textContent = "Password strength: Weak";
        else if (score <= 4) label.textContent = "Password strength: Moderate";
        else if (score === 5) label.textContent = "Password strength: Strong";
        else label.textContent = "Password strength: Very Strong";
      }
    };

    pwInput.addEventListener("input", evaluate);
    evaluate();
  }

  // 3. Copy buttons (e.g., 2FA secret key / backup codes)
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const el = document.getElementById(btn.getAttribute("data-copy-target"));
      if (!el) return;
      const text = (el.innerText || el.value || "").trim();
      try {
        await navigator.clipboard.writeText(text);
        const old = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => {
          btn.textContent = old;
        }, 1600);
      } catch (_err) {
        btn.textContent = "Select & Copy";
      }
    });
  });

  // 4. SQLi Security Lab quick-fill payload buttons
  document.querySelectorAll("[data-fill-payload]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const input = document.getElementById("sqli-payload-input");
      if (!input) return;
      input.value = chip.getAttribute("data-fill-payload") || "";
      input.focus();
    });
  });

  // 5. Confirmation prompt for destructive security forms (without inline JS)
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });
});
