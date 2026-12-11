(function () {
  const state = {
    lang: localStorage.getItem("proofpass_lang") || "ar",
    activeTab: "passport",
    verifyMode: "pioneer",
    chain: "pi",
    piReady: false,
    passport: {
      username: "Pepe08087",
      passportId: "PP-8087-PI",
      verified: false,
      trustScore: 35,
      txid: null,
      ledger: null,
      proofHash: null,
      credentials: [],
    },
  };

  function t(key) {
    const dict = (window.PROOFPASS_I18N && window.PROOFPASS_I18N[state.lang]) || {};
    return dict[key] || key;
  }

  function showToast(msg, duration = 3000) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.remove("show"), duration);
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function applyLanguage() {
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
    document.getElementById("btnLang").textContent = state.lang === "ar" ? "EN" : "عربي";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
    updateVerifyPlaceholder();
    renderPassport();
  }

  async function loadEcosystemStats() {
    try {
      const res = await fetch("/api/v1/ecosystem");
      const data = await res.json();
      if (data && data.ok && data.stats) {
        const elV = document.getElementById("statVerified");
        const elC = document.getElementById("statCreds");
        const elA = document.getElementById("statAudits");
        if (elV) elV.textContent = String(data.stats.verifiedPassports || 0);
        if (elC) elC.textContent = String(data.stats.totalCredentials || 0);
        if (elA) elA.textContent = String(data.stats.totalAudits || 0);
      }
    } catch (_) {}
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    const target = document.getElementById(`tab-${tab}`);
    if (target) target.classList.add("active");
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-tab") === tab);
    });
    if (tab === "ecosystem") {
      loadEcosystemStats();
      tryLiveApi();
    }
  }

  function getVerifyUrl(username) {
    const origin = window.location.origin && window.location.origin !== "null"
      ? window.location.origin
      : "https://celadon-smakager-b1da15.netlify.app";
    return `${origin}/?verify=${encodeURIComponent(username)}`;
  }

  function renderPassport() {
    const p = state.passport;
    document.getElementById("ppUsername").textContent = `@${p.username}`;
    document.getElementById("ppPassportId").textContent = p.passportId || "PP-0000-PI";
    document.getElementById("ppScore").textContent = `${p.trustScore || 0} / 100`;
    document.getElementById("ppScoreBar").style.width = `${Math.min(100, Math.max(5, Number(p.trustScore || 0)))}%`;

    const badgeEl = document.getElementById("ppBadge");
    badgeEl.className = `status-chip ${p.verified ? "verified" : "unverified"}`;
    badgeEl.textContent = p.verified ? t("verifiedBadge") : t("unverifiedBadge");

    const verifyBtn = document.getElementById("btnVerifyPi");
    verifyBtn.textContent = p.verified ? t("btnStampMore") : t("btnVerifyPi");

    const qrBox = document.getElementById("ppQrContainer");
    if (window.ProofPassQR && qrBox) {
      qrBox.innerHTML = window.ProofPassQR.renderSvg(getVerifyUrl(p.username), 104);
    }

    const creds = Array.isArray(p.credentials) ? p.credentials : [];
    document.getElementById("ppCredCount").textContent = String(creds.length);
    const listEl = document.getElementById("ppCredList");
    if (!creds.length) {
      listEl.innerHTML = `<p class="muted-note">${escapeHtml(t("noCredentials"))}</p>`;
    } else {
      listEl.innerHTML = creds.map((c) => `
        <div class="cred-item">
          <div class="cred-top">
            <span>✓ ${escapeHtml(c.title)}</span>
            <span class="pill pill-net">${escapeHtml(c.amount_pi || (window.PROOFPASS_NET ? window.PROOFPASS_NET.feeAmount : 0.1))} ${window.PROOFPASS_NET ? window.PROOFPASS_NET.feeUnit : "Test-Pi"}</span>
          </div>
          <div class="metric-label" style="margin-top:6px;">${escapeHtml(t("proofHashLabel"))}</div>
          <div class="mono">${escapeHtml((c.proof_hash || "").slice(0, 32))}...</div>
        </div>
      `).join("");
    }

    const apiPreview = document.getElementById("apiEndpointPreview");
    if (apiPreview) {
      apiPreview.textContent = `GET /api/v1/verify/${p.username}`;
    }
  }

  async function initPiSdk() {
    if (typeof window.Pi === "undefined") return;
    try {
      window.Pi.init({ version: "2.0", sandbox: (document.referrer || "").includes("sandbox.minepi.com") });
      state.piReady = true;
    } catch (_) {
      state.piReady = false;
    }
  }

  async function authenticatePi() {
    if (!state.piReady || typeof window.Pi === "undefined") {
      showToast(t("toastPreviewMode"), 3600);
      await loadPublicPassportIntoCard(state.passport.username);
      return;
    }

    try {
      const auth = await window.Pi.authenticate(["username", "payments"], onIncompletePaymentFound);
      if (!auth || !auth.user || !auth.user.username) return;
      const res = await fetch("/api/auth/pi", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          accessToken: auth.accessToken,
          username: auth.user.username,
          uid: auth.user.uid,
        }),
      });
      const data = await res.json();
      if (data.ok && data.passport) {
        state.passport = data.passport;
        document.getElementById("btnConnectPi").textContent = `✓ ${t("connectedAs")}`;
        renderPassport();
      }
    } catch (_) {
      showToast(t("toastError"));
    }
  }

  function onIncompletePaymentFound(payment) {
    if (!payment || !payment.identifier) return;
    const txid = payment.transaction && payment.transaction.txid;
    if (txid) {
      fetch("/api/payments/complete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          paymentId: payment.identifier,
          txid,
          username: state.passport.username,
        }),
      }).catch(() => {});
    }
  }

  async function startVerificationPayment() {
    if (!state.piReady || typeof window.Pi === "undefined") {
      showToast(t("toastPreviewMode"), 3800);
      return;
    }

    const btn = document.getElementById("btnVerifyPi");
    btn.disabled = true;
    try {
      window.Pi.createPayment(
        {
          amount: (window.PROOFPASS_NET ? window.PROOFPASS_NET.feeAmount : 0.1),
          memo: state.passport.verified
            ? `ProofPass Credential Stamp (@${state.passport.username})`
            : `ProofPass Identity Verification (@${state.passport.username})`,
          metadata: {
            type: state.passport.verified ? "credential_stamp" : "identity_verify",
            username: state.passport.username,
          },
        },
        {
          onReadyForServerApproval: async (paymentId) => {
            showToast(t("toastVerifying"), 4000);
            await fetch("/api/payments/approve", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ paymentId }),
            });
          },
          onReadyForServerCompletion: async (paymentId, txid) => {
            const res = await fetch("/api/payments/complete", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                paymentId,
                txid,
                username: state.passport.username,
                type: state.passport.verified ? "credential_stamp" : "identity_verify",
                title: state.passport.verified
                  ? "Verified Ecosystem Credential"
                  : "Verified Pioneer Passport",
              }),
            });
            const data = await res.json();
            if (data.ok && data.passport) {
              state.passport = data.passport;
              renderPassport();
              showToast(t("toastVerifiedOk"), 3600);
            } else {
              showToast(data.error || t("toastError"), 3600);
            }
            btn.disabled = false;
          },
          onCancel: () => {
            btn.disabled = false;
          },
          onError: () => {
            showToast(t("toastError"));
            btn.disabled = false;
          },
        }
      );
    } catch (_) {
      showToast(t("toastError"));
      btn.disabled = false;
    }
  }

  async function loadPublicPassportIntoCard(username) {
    try {
      const res = await fetch(`/api/v1/verify/${encodeURIComponent(username)}`);
      const data = await res.json();
      if (data.ok) {
        state.passport = {
          username: data.username,
          passportId: data.passportId,
          verified: Boolean(data.verified),
          trustScore: Number(data.trustScore || 35),
          txid: data.txid,
          ledger: data.ledger,
          proofHash: data.proofHash,
          credentials: data.credentials || [],
        };
        renderPassport();
      }
    } catch (_) {
      // Static local preview without worker
    }
  }

  function updateVerifyPlaceholder() {
    const input = document.getElementById("verifyInput");
    const chainRow = document.getElementById("chainSwitchRow");
    if (!input) return;
    if (state.verifyMode === "pioneer") {
      input.placeholder = t("placeholderPioneer");
      chainRow.classList.add("hidden");
    } else if (state.verifyMode === "chain") {
      input.placeholder = t("placeholderChain");
      chainRow.classList.remove("hidden");
    } else {
      input.placeholder = t("placeholderApp");
      chainRow.classList.add("hidden");
    }
  }

  async function runVerifyLookup(overrideQuery) {
    const input = document.getElementById("verifyInput");
    const q = String(overrideQuery !== undefined ? overrideQuery : input.value).trim();
    if (!q) return;
    if (overrideQuery !== undefined) input.value = q;

    const area = document.getElementById("verifyResultArea");
    area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("loading"))}</p></div>`;

    try {
      if (state.verifyMode === "pioneer") {
        const cleanUser = q.replace(/^@+/, "");
        const res = await fetch(`/api/v1/verify/${encodeURIComponent(cleanUser)}`);
        const data = await res.json();
        renderPioneerLookupResult(data, area);
      } else if (state.verifyMode === "chain") {
        const res = await fetch(`/api/v1/blockchain/lookup?q=${encodeURIComponent(q)}&chain=${encodeURIComponent(state.chain)}`);
        const data = await res.json();
        renderChainLookupResult(data, area);
      } else {
        const res = await fetch("/api/v1/audit-app", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: q }),
        });
        const data = await res.json();
        renderAppAuditResult(data, area);
      }
    } catch (_) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("toastError"))}</p></div>`;
    }
  }

  function renderPioneerLookupResult(data, area) {
    if (!data || !data.ok) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml((data && data.error) || t("toastError"))}</p></div>`;
      return;
    }

    const verifiedClass = data.verified ? "verified" : "unverified";
    const badgeText = data.verified ? t("verifiedBadge") : t("unverifiedBadge");
    const explorerBtn = data.explorerUrl
      ? `<a href="${escapeHtml(data.explorerUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-glass" style="margin-top:10px;text-decoration:none;">${escapeHtml(t("btnOpenExplorer"))}</a>`
      : "";

    area.innerHTML = `
      <div class="glass-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;">
          <div style="font-size:1.1rem;font-weight:800;direction:ltr;">@${escapeHtml(data.username)}</div>
          <span class="status-chip ${verifiedClass}">${escapeHtml(badgeText)}</span>
        </div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("passportIdLabel"))}</span><span class="kv-val mono">${escapeHtml(data.passportId)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("trustScoreLabel"))}</span><span class="kv-val ltr-num">${escapeHtml(data.trustScore)} / 100</span></div>
        ${!data.found ? `<p class="muted-note" style="margin-top:8px;">${escapeHtml(t("notFoundPioneer"))}</p>` : ""}
      </div>
      <div class="glass-card">
        <h3 class="section-title">${escapeHtml(t("blockchainProofTitle"))}</h3>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("statusLabel"))}</span><span class="kv-val">${escapeHtml(data.txid ? t("statusSuccess") : t("statusPending"))}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("ledgerLabel"))}</span><span class="kv-val mono">${data.ledger ? `#${escapeHtml(data.ledger)}` : "—"}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("txHashLabel"))}</span><span class="kv-val mono">${data.txid ? `${escapeHtml(data.txid.slice(0, 18))}...` : "—"}</span></div>
        ${explorerBtn}
      </div>
    `;
  }

  function renderChainLookupResult(data, area) {
    if (!data || !data.ok) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml((data && data.error) || t("toastError"))}</p></div>`;
      return;
    }

    const rows = data.type === "transaction"
      ? `
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("statusLabel"))}</span><span class="kv-val">${data.successful ? "✓ OK" : "Failed"}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("ledgerLabel"))}</span><span class="kv-val mono">#${escapeHtml(data.ledger)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("txHashLabel"))}</span><span class="kv-val mono">${escapeHtml((data.hash || "").slice(0, 22))}...</span></div>
      `
      : `
        <div class="kv-row"><span class="kv-key">Account</span><span class="kv-val mono">${escapeHtml((data.accountId || "").slice(0, 18))}...</span></div>
        <div class="kv-row"><span class="kv-key">Balance</span><span class="kv-val mono">${escapeHtml(data.balance)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("ledgerLabel"))}</span><span class="kv-val mono">#${escapeHtml(data.lastModifiedLedger || "—")}</span></div>
      `;

    area.innerHTML = `
      <div class="glass-card">
        <h3 class="section-title">${escapeHtml(t("blockchainProofTitle"))} <span class="pill pill-net">${escapeHtml(data.network)}</span></h3>
        ${rows}
        <a href="${escapeHtml(data.explorerUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-glass" style="margin-top:10px;text-decoration:none;">${escapeHtml(t("btnOpenExplorer"))}</a>
      </div>
    `;
  }

  function renderAppAuditResult(data, area) {
    if (!data || !data.ok || !data.audit) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml((data && data.error) || t("toastError"))}</p></div>`;
      return;
    }
    const a = data.audit;
    const mark = (ok) => (ok ? "✓" : "✕");
    area.innerHTML = `
      <div class="glass-card">
        <h3 class="section-title">${escapeHtml(t("appAuditTitle"))} <span class="pill pill-net ltr-num">${escapeHtml(a.trustScore)} / 100</span></h3>
        <div class="kv-row"><span class="kv-key">App</span><span class="kv-val">${escapeHtml(a.appName)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(a.httpsOk)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkValidation"))}</span><span class="kv-val">${mark(a.validationKeyOk)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkPiSdk"))}</span><span class="kv-val">${mark(a.piSdkOk)}</span></div>
      </div>
    `;
  }

  async function tryLiveApi() {
    const pre = document.getElementById("apiJsonPreview");
    const u = state.passport.username || "Pepe08087";
    pre.textContent = t("loading");
    try {
      const res = await fetch(`/api/v1/verify/${encodeURIComponent(u)}`);
      const data = await res.json();
      pre.textContent = JSON.stringify(data, null, 2);
    } catch (_) {
      pre.textContent = JSON.stringify({
        ok: true,
        username: u,
        verified: state.passport.verified,
        passportId: state.passport.passportId,
        trustScore: state.passport.trustScore,
        network: (window.PROOFPASS_NET ? window.PROOFPASS_NET.network : "pi-testnet"),
        phase2SorobanReady: true,
      }, null, 2);
    }
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => showToast(t("toastCopied"))).catch(() => showToast(t("toastCopied")));
    } else {
      showToast(t("toastCopied"));
    }
  }

  function bindEvents() {
    document.getElementById("btnLang").addEventListener("click", () => {
      state.lang = state.lang === "ar" ? "en" : "ar";
      localStorage.setItem("proofpass_lang", state.lang);
      applyLanguage();
    });

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
    });

    document.getElementById("btnConnectPi").addEventListener("click", authenticatePi);
    document.getElementById("btnVerifyPi").addEventListener("click", startVerificationPayment);
    document.getElementById("btnCopyVerifyLink").addEventListener("click", () => {
      copyText(getVerifyUrl(state.passport.username));
    });

    document.querySelectorAll(".mode-pills .mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.verifyMode = btn.getAttribute("data-mode");
        document.querySelectorAll(".mode-pills .mode-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        updateVerifyPlaceholder();
      });
    });

    document.querySelectorAll("#chainSwitchRow .mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.chain = btn.getAttribute("data-chain");
        document.querySelectorAll("#chainSwitchRow .mode-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
      });
    });

    document.getElementById("btnRunVerify").addEventListener("click", () => runVerifyLookup());
    document.getElementById("verifyInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") runVerifyLookup();
    });

    document.querySelectorAll(".btn-quick-audit").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetUrl = btn.getAttribute("data-url");
        state.verifyMode = "app";
        document.querySelectorAll(".mode-pills .mode-btn").forEach((b) => {
          b.classList.toggle("active", b.getAttribute("data-mode") === "app");
        });
        updateVerifyPlaceholder();
        switchTab("verify");
        runVerifyLookup(targetUrl);
      });
    });

    document.getElementById("btnTryApi").addEventListener("click", tryLiveApi);
    document.getElementById("btnCopyApi").addEventListener("click", () => {
      const origin = window.location.origin && window.location.origin !== "null"
        ? window.location.origin
        : ((window.PROOFPASS_NET && window.PROOFPASS_NET.isMainnet) ? "https://proofpass-mainnet.hriguisofiane.workers.dev" : "https://proofpass-testnet.hriguisofiane.workers.dev");
      copyText(`${origin}/api/v1/verify/${encodeURIComponent(state.passport.username)}`);
    });
  }

  async function boot() {
    bindEvents();
    applyLanguage();
    await initPiSdk();

    const params = new URLSearchParams(window.location.search);
    const verifyUser = params.get("verify");
    if (verifyUser) {
      switchTab("verify");
      runVerifyLookup(verifyUser);
    } else {
      loadPublicPassportIntoCard(state.passport.username);
    }
  }

  boot();
})();
