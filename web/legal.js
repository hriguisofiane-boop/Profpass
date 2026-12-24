(function () {
  const supported = ["ar", "en", "fr", "es", "zh", "ko", "vi", "id"];
  const norm = (raw) => {
    const s = String(raw || "").trim().toLowerCase();
    if (!s) return null;
    let p = s.split(/[-_]/)[0].slice(0, 2);
    if (p === "in") p = "id";
    return supported.includes(p) ? p : null;
  };
  const saved = norm(localStorage.getItem("proofpass_lang"));
  const nav = typeof navigator !== "undefined" ? norm(navigator.language || (navigator.languages && navigator.languages[0])) : null;
  const locale = saved || nav || "en";
  document.documentElement.lang = locale;
  document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";

  const isTerms = /terms/i.test(window.location.pathname || "");
  const legalData = window.PROOFPASS_LEGAL && (isTerms ? window.PROOFPASS_LEGAL.terms : window.PROOFPASS_LEGAL.privacy);
  const entry = legalData && (legalData[locale] || legalData.en);
  const main = document.querySelector("main");

  if (entry && main) {
    const esc = (str) => String(str ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    const backText = (window.PROOFPASS_I18N && window.PROOFPASS_I18N[locale] && window.PROOFPASS_I18N[locale].btnCloseReturnPassport) || "← Back to ProofPass";
    const sectionsHtml = (entry.sections || []).map((s) => `
      <h2>${esc(s.heading)}</h2>
      ${s.body ? `<p>${esc(s.body)}</p>` : ""}
      ${Array.isArray(s.bullets) ? `<ul>${s.bullets.map((b) => `<li>${esc(b)}</li>`).join("")}</ul>` : ""}
    `).join("");
    main.innerHTML = `<section id="legal-${locale}" lang="${locale}" dir="${locale === "ar" ? "rtl" : "ltr"}">
      <h1>${esc(entry.title)}</h1>
      <p><strong>${esc(entry.effectiveLabel)}</strong> ${esc(entry.effectiveDate)}</p>
      <p>${esc(entry.intro)}</p>
      ${sectionsHtml}
      <p><a href="/">${esc(backText)}</a></p>
    </section>`;
    document.title = entry.title;
    return;
  }

  const fallback = locale === "ar" ? "ar" : "en";
  const arEl = document.getElementById("legal-ar");
  const enEl = document.getElementById("legal-en");
  if (arEl) arEl.hidden = fallback !== "ar";
  if (enEl) enEl.hidden = fallback !== "en";
  const h1 = document.querySelector(`#legal-${fallback} h1`);
  if (h1) document.title = h1.textContent;
})();
