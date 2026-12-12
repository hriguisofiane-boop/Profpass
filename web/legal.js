(function () {
  const locale = localStorage.getItem("proofpass_lang") === "en" ? "en" : "ar";
  document.documentElement.lang = locale;
  document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";
  document.getElementById("legal-ar").hidden = locale !== "ar";
  document.getElementById("legal-en").hidden = locale !== "en";
  document.title = document.querySelector(`#legal-${locale} h1`).textContent;
})();
