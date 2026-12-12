(function () {
  const state = {
    lang: localStorage.getItem("proofpass_lang") || "ar",
    activeTab: "passport",
    verifyMode: "pioneer",
    chain: "pi",
    piReady: false,
    authenticated: false,
    sessionToken: null,
    piUid: null,
    sessionSeq: 0,
    pendingIncompletePayment: null,
    pendingVerificationPayment: null,
    completingPayment: false,
    activePaymentSeq: null,
    connectScan: null,
    connectChallenge: null,
    connectVerifiedApp: null,
    passport: {
      username: null,
      passportId: "PP-XXXX-PI",
      verified: false,
      trustScore: 0,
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

  function formatCredentialAmount(c) {
    const amt = c && c.amount_pi !== undefined && c.amount_pi !== null ? Number(c.amount_pi) : 0;
    const net = c && c.payment_network ? String(c.payment_network).toLowerCase() : "";
    if (net === "pi-mainnet") return `${amt} Pi`;
    if (net === "pi-testnet") return `${amt} Test-Pi`;
    return `${amt} Pi · ${t("networkUnrecorded")}`;
  }

  async function loadServerConfig() {
    try {
      const res = await fetch("/api/config");
      const data = await res.json();
      if (data && data.ok && data.config && typeof window.applyProofPassConfig === "function") {
        window.applyProofPassConfig(data.config);
        applyLanguage();
      }
    } catch (_) {}
  }

  function getCurrentNetKey() {
    return (window.PROOFPASS_NET && window.PROOFPASS_NET.network) || "pi-testnet";
  }

  function getActivePiUid() {
    return String(state.piUid || (state.passport && state.passport.piUid) || "").trim();
  }

  function getPendingStorageKey(uidOverride, netOverride) {
    const uid = String(uidOverride || getActivePiUid()).trim();
    if (!uid) return null;
    const net = String(netOverride || getCurrentNetKey()).trim();
    return `proofpass_pending_payment_${net}_${uid.toLowerCase()}`;
  }

  function syncVerifyButtonState() {
    const btn = document.getElementById("btnVerifyPi");
    if (!btn) return;
    btn.disabled = Boolean(state.completingPayment && state.activePaymentSeq === state.sessionSeq);
  }

  function resetSessionPaymentState() {
    state.sessionSeq += 1;
    state.pendingVerificationPayment = null;
    state.pendingIncompletePayment = null;
    state.completingPayment = false;
    state.activePaymentSeq = null;
    syncVerifyButtonState();
    return state.sessionSeq;
  }

  function applyAuthenticatedSession(authData) {
    const seq = resetSessionPaymentState();
    state.authenticated = true;
    state.sessionToken = authData.sessionToken;
    state.piUid = (authData.user && authData.user.uid) || (authData.passport && authData.passport.piUid) || null;
    state.passport = authData.passport;
    if (authData.config && typeof window.applyProofPassConfig === "function") {
      window.applyProofPassConfig(authData.config);
      applyLanguage();
    } else {
      renderPassport();
    }
    return seq;
  }

  function saveLocalPendingPayment(p, uidOverride, netOverride) {
    if (!p || !p.paymentId || !p.txid) return;
    const uid = String(uidOverride || getActivePiUid()).trim();
    const net = String(netOverride || getCurrentNetKey()).trim();
    const key = getPendingStorageKey(uid, net);
    const rec = {
      paymentId: String(p.paymentId),
      txid: String(p.txid),
      piUid: uid,
      network: net,
      status: "pending_verification",
      savedAt: p.savedAt || new Date().toISOString(),
    };
    state.pendingVerificationPayment = rec;
    if (key) {
      try {
        localStorage.setItem(key, JSON.stringify(rec));
      } catch (_) {}
    }
  }

  function loadLocalPendingPayment(uidOverride, netOverride) {
    const uid = String(uidOverride || getActivePiUid()).trim();
    const net = String(netOverride || getCurrentNetKey()).trim();
    const key = getPendingStorageKey(uid, net);
    if (!key) return null;
    try {
      const raw = localStorage.getItem(key);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (
        parsed && parsed.paymentId && parsed.txid &&
        parsed.network === net &&
        (!parsed.piUid || String(parsed.piUid).toLowerCase() === uid.toLowerCase())
      ) {
        return parsed;
      }
    } catch (_) {}
    return null;
  }

  function clearLocalPendingPayment(uidOverride, netOverride) {
    state.pendingVerificationPayment = null;
    const key = getPendingStorageKey(uidOverride, netOverride);
    if (key) {
      try {
        localStorage.removeItem(key);
      } catch (_) {}
    }
  }

  async function restorePendingPaymentsAfterLogin() {
    const mySeq = state.sessionSeq;
    const myUid = getActivePiUid();
    const myNet = getCurrentNetKey();
    const myToken = state.sessionToken;

    // Clear in-memory pending state before hydrating strictly for the current account+network
    state.pendingVerificationPayment = null;
    const localRec = loadLocalPendingPayment(myUid, myNet);
    if (localRec) {
      state.pendingVerificationPayment = localRec;
    }
    renderPassport();

    if (state.authenticated && myToken && myUid) {
      try {
        const res = await fetch("/api/payments/pending", {
          headers: { Authorization: `Bearer ${myToken}` },
        });
        if (mySeq !== state.sessionSeq) return { stale: true };
        if (res.ok) {
          const data = await res.json();
          if (mySeq !== state.sessionSeq) return { stale: true };
          if (data && data.ok && Array.isArray(data.pending) && data.pending.length > 0) {
            saveLocalPendingPayment(data.pending[0], myUid, myNet);
          } else if (data && data.ok && Array.isArray(data.pending) && data.pending.length === 0 && localRec) {
            const p = state.passport || {};
            const creds = Array.isArray(p.credentials) ? p.credentials : [];
            const alreadySettled =
              p.txid === localRec.txid ||
              p.paymentId === localRec.paymentId ||
              creds.some((c) => c.txid === localRec.txid || c.payment_id === localRec.paymentId);
            if (alreadySettled) {
              clearLocalPendingPayment(myUid, myNet);
            }
          }
        }
      } catch (_) {
        if (mySeq !== state.sessionSeq) return { stale: true };
        // Keep localRec if network is temporarily offline
      }
    }
    if (mySeq !== state.sessionSeq) return { stale: true };
    renderPassport();
    return { stale: false, pending: state.pendingVerificationPayment };
  }

  async function submitPaymentCompletion(paymentId, txid) {
    if (!paymentId || !txid || !state.authenticated || !state.sessionToken) return { ok: false };
    if (state.completingPayment) return { ok: false, busy: true };
    const mySeq = state.sessionSeq;
    const myUid = getActivePiUid();
    const myNet = getCurrentNetKey();
    const myToken = state.sessionToken;

    state.completingPayment = true;
    state.activePaymentSeq = mySeq;
    syncVerifyButtonState();

    // Persist locally immediately so even a sudden network drop preserves paymentId & txid
    saveLocalPendingPayment({ paymentId, txid }, myUid, myNet);
    renderPassport();

    try {
      const res = await fetch("/api/payments/complete", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${myToken}`,
        },
        body: JSON.stringify({ paymentId, txid }),
      });
      const data = await res.json().catch(() => ({}));
      if (mySeq !== state.sessionSeq) return { ok: false, stale: true };

      if (res.status === 202 || (data && (data.pending || data.status === "pending_verification"))) {
        saveLocalPendingPayment({ paymentId, txid }, myUid, myNet);
        renderPassport();
        showToast(t("toastPendingVerification"), 4200);
        return { ok: false, pending: true, status: 202, data };
      }

      if (res.status === 503 || (data && data.temporaryUnavailable)) {
        saveLocalPendingPayment({ paymentId, txid }, myUid, myNet);
        renderPassport();
        showToast((state.lang === "ar" && data.errorAr) || data.error || t("toastPendingNetworkSaved"), 4200);
        return { ok: false, pending: true, status: 503, data };
      }

      if (res.ok && data && data.ok && data.passport) {
        clearLocalPendingPayment(myUid, myNet);
        state.passport = data.passport;
        renderPassport();
        showToast(t("toastVerifiedOk"), 3600);
        return { ok: true, status: 200, data };
      }

      if (data && data.cancelled) {
        clearLocalPendingPayment(myUid, myNet);
        renderPassport();
        showToast(t("toastPaymentCancelled"), 4000);
        return { ok: false, cancelled: true, status: res.status, data };
      }

      if (res.status === 400 || res.status === 403 || res.status === 409) {
        clearLocalPendingPayment(myUid, myNet);
        renderPassport();
      }
      showToast((data && data.error) || t("toastError"), 4000);
      return { ok: false, status: res.status, data };
    } catch (_) {
      if (mySeq !== state.sessionSeq) return { ok: false, stale: true };
      saveLocalPendingPayment({ paymentId, txid }, myUid, myNet);
      renderPassport();
      showToast(t("toastPendingNetworkSaved"), 4200);
      return { ok: false, networkError: true, pending: true };
    } finally {
      if (mySeq === state.sessionSeq) {
        state.completingPayment = false;
        state.activePaymentSeq = null;
        syncVerifyButtonState();
      }
    }
  }

  async function resumePendingVerification() {
    const pending = state.pendingVerificationPayment || loadLocalPendingPayment();
    if (!pending || !pending.paymentId || !pending.txid) return { ok: false };
    showToast(t("resumingPayment"), 3000);
    return submitPaymentCompletion(pending.paymentId, pending.txid);
  }

  async function resumePendingPayment() {
    const pending = state.pendingIncompletePayment;
    if (!pending || !state.authenticated || !state.sessionToken) return;
    state.pendingIncompletePayment = null;
    if (!pending.paymentId || !pending.txid) return;
    showToast(t("resumingPayment"), 3600);
    await submitPaymentCompletion(pending.paymentId, pending.txid);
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
    if (Array.isArray(state.connectedApps) && state.connectedApps.length) {
      renderConnectedAppsList(state.connectedApps);
    }
    const pubCard = document.getElementById("publicAppVerifyCard");
    if (state.publicVerifyApp && pubCard && !pubCard.classList.contains("hidden")) {
      renderPublicAppVerification(state.publicVerifyApp);
    }
    const scanBox = document.getElementById("connectScanResult");
    if (state.connectScan && scanBox && !scanBox.classList.contains("hidden")) {
      renderConnectScanResult(state.connectScan);
    }
    const doneBox = document.getElementById("connectStepDone");
    if (state.connectVerifiedApp && doneBox && !doneBox.classList.contains("hidden")) {
      renderConnectedAppSuccess(state.connectVerifiedApp);
    }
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
    const isAuth = Boolean(state.authenticated && p && p.username);
    const connectBtn = document.getElementById("btnConnectPi");
    const badgeEl = document.getElementById("ppBadge");
    const verifyBtn = document.getElementById("btnVerifyPi");
    const copyBtn = document.getElementById("btnCopyVerifyLink");
    const qrBox = document.getElementById("ppQrContainer");
    const qrWrap = qrBox ? qrBox.closest(".qr-wrap") : null;
    const qrCap = document.getElementById("ppQrCaption");
    const listEl = document.getElementById("ppCredList");

    if (!isAuth) {
      document.getElementById("ppUsername").textContent = "@Pioneer";
      document.getElementById("ppPassportId").textContent = "PP-XXXX-PI";
      document.getElementById("ppScore").textContent = "— / 100";
      document.getElementById("ppScoreBar").style.width = "0%";
      badgeEl.className = "status-chip guest";
      badgeEl.textContent = t("guestBadge");
      verifyBtn.textContent = t("guestSignInBtn");
      if (connectBtn) {
        connectBtn.textContent = t("connectPi");
        connectBtn.classList.add("btn-connect-glow");
      }
      if (copyBtn) copyBtn.classList.add("btn-dimmed");
      if (qrWrap) qrWrap.classList.add("qr-locked");
      if (qrCap) qrCap.textContent = t("qrLockedCaption");
      if (qrBox) {
        qrBox.innerHTML = `<div class="qr-locked-box"><svg class="qr-lock-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg></div>`;
      }
      document.getElementById("ppCredCount").textContent = "0";
      if (listEl) listEl.innerHTML = `<p class="muted-note">${escapeHtml(t("noCredsGuest"))}</p>`;
      const apiPreview = document.getElementById("apiEndpointPreview");
      if (apiPreview) apiPreview.textContent = "GET /api/v1/verify/Pepe08087";
      return;
    }

    document.getElementById("ppUsername").textContent = `@${p.username}`;
    document.getElementById("ppPassportId").textContent = p.passportId || "PP-0000-PI";
    document.getElementById("ppScore").textContent = `${p.trustScore || 0} / 100`;
    document.getElementById("ppScoreBar").style.width = `${Math.min(100, Math.max(5, Number(p.trustScore || 0)))}%`;

    const hasPending = Boolean(state.pendingVerificationPayment && state.pendingVerificationPayment.paymentId && state.pendingVerificationPayment.txid);
    if (hasPending) {
      badgeEl.className = "status-chip unverified";
      badgeEl.textContent = t("pendingVerificationBadge");
      verifyBtn.textContent = t("btnResumeVerification");
    } else {
      badgeEl.className = `status-chip ${p.verified ? "verified" : "unverified"}`;
      badgeEl.textContent = p.verified ? t("verifiedBadge") : t("unverifiedBadge");
      verifyBtn.textContent = p.verified ? t("btnStampMore") : t("btnVerifyPi");
    }
    syncVerifyButtonState();

    if (connectBtn) {
      connectBtn.textContent = `✓ ${t("connectedAs")}`;
      connectBtn.classList.remove("btn-connect-glow");
    }
    if (copyBtn) copyBtn.classList.remove("btn-dimmed");
    if (qrWrap) qrWrap.classList.remove("qr-locked");
    if (qrCap) qrCap.textContent = t("qrCaption");
    if (window.ProofPassQR && qrBox) {
      qrBox.innerHTML = window.ProofPassQR.renderSvg(getVerifyUrl(p.username), 104);
    }

    const creds = Array.isArray(p.credentials) ? p.credentials : [];
    document.getElementById("ppCredCount").textContent = String(creds.length);
    if (!creds.length) {
      listEl.innerHTML = `<p class="muted-note">${escapeHtml(t("noCredentials"))}</p>`;
    } else {
      listEl.innerHTML = creds.map((c) => `
        <div class="cred-item">
          <div class="cred-top">
            <span>✓ ${escapeHtml(c.title)}</span>
            <span class="pill pill-net">${escapeHtml(formatCredentialAmount(c))}</span>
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
      const sandbox = !(window.PROOFPASS_NET && window.PROOFPASS_NET.isMainnet) && /^https:\/\/sandbox\.minepi\.com(?:\/|$)/i.test(document.referrer || "");
      window.Pi.init({ version: "2.0", sandbox });
      state.piReady = true;
    } catch (_) {
      state.piReady = false;
    }
  }

  async function authenticatePi() {
    if (!state.piReady || typeof window.Pi === "undefined") {
      showToast(t("toastPreviewMode"), 3600);
      return;
    }

    try {
      const auth = await window.Pi.authenticate(["username", "payments"], onIncompletePaymentFound);
      if (!auth || !auth.accessToken) {
        state.authenticated = false;
        state.sessionToken = null;
        showToast(t("toastAuthRequired"), 3800);
        return;
      }
      const res = await fetch("/api/auth/pi", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ accessToken: auth.accessToken }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok || !data.passport || !data.sessionToken) {
        resetSessionPaymentState();
        state.authenticated = false;
        state.sessionToken = null;
        state.piUid = null;
        renderPassport();
        showToast((data && data.error) || t("toastAuthRequired"), 4000);
        return;
      }
      const pendingSdkPayment = state.pendingIncompletePayment;
      const mySeq = applyAuthenticatedSession(data);
      await restorePendingPaymentsAfterLogin();
      if (mySeq !== state.sessionSeq) return;
      if (pendingSdkPayment) {
        state.pendingIncompletePayment = pendingSdkPayment;
        await resumePendingPayment();
      }
    } catch (_) {
      state.authenticated = false;
      state.sessionToken = null;
      showToast(t("toastAuthRequired"), 3800);
    }
  }

  function onIncompletePaymentFound(payment) {
    if (!payment || !payment.identifier) return;
    const txid = payment.transaction && payment.transaction.txid;
    if (!txid) return;
    state.pendingIncompletePayment = { paymentId: payment.identifier, txid };
    if (state.authenticated && state.sessionToken) {
      resumePendingPayment();
    }
  }

  async function startVerificationPayment() {
    if (!state.piReady || typeof window.Pi === "undefined") {
      showToast(t("toastPreviewMode"), 3800);
      return;
    }
    if (state.completingPayment && state.activePaymentSeq === state.sessionSeq) return;

    const mySeq = state.sessionSeq;
    const myToken = state.sessionToken;
    const myUsername = state.passport && state.passport.username;
    const myVerified = Boolean(state.passport && state.passport.verified);
    state.completingPayment = true;
    state.activePaymentSeq = mySeq;
    syncVerifyButtonState();

    const releaseIfCurrent = () => {
      if (mySeq !== state.sessionSeq) return;
      state.completingPayment = false;
      state.activePaymentSeq = null;
      syncVerifyButtonState();
    };

    try {
      window.Pi.createPayment(
        {
          amount: (window.PROOFPASS_NET ? window.PROOFPASS_NET.feeAmount : 0.1),
          memo: myVerified
            ? `ProofPass Credential Stamp (@${myUsername})`
            : `ProofPass Identity Verification (@${myUsername})`,
          metadata: {
            type: myVerified ? "credential_stamp" : "identity_verify",
            username: myUsername,
          },
        },
        {
          onReadyForServerApproval: async (paymentId) => {
            if (mySeq !== state.sessionSeq) return;
            showToast(t("toastVerifying"), 4000);
            const approveRes = await fetch("/api/payments/approve", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${myToken}`,
              },
              body: JSON.stringify({ paymentId }),
            });
            if (mySeq !== state.sessionSeq) return;
            if (!approveRes.ok) {
              const errData = await approveRes.json().catch(() => ({}));
              showToast((errData && errData.error) || t("toastError"), 4000);
              releaseIfCurrent();
              throw new Error((errData && errData.error) || "Payment approval rejected");
            }
          },
          onReadyForServerCompletion: async (paymentId, txid) => {
            if (mySeq !== state.sessionSeq) return;
            // Hand off lock cleanly to submitPaymentCompletion for the same sessionSeq
            state.completingPayment = false;
            state.activePaymentSeq = null;
            await submitPaymentCompletion(paymentId, txid);
            syncVerifyButtonState();
          },
          onCancel: () => {
            releaseIfCurrent();
          },
          onError: () => {
            if (mySeq !== state.sessionSeq) return;
            showToast(t("toastError"));
            releaseIfCurrent();
          },
        }
      );
    } catch (_) {
      if (mySeq !== state.sessionSeq) return;
      showToast(t("toastError"));
      releaseIfCurrent();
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
    if (data.found === false || data.registered === false) {
      const msg = state.lang === "ar" ? (data.message || t("unregisteredMsg")) : (data.messageEn || t("unregisteredMsg"));
      const attBadge = data.attestation && data.attestation.signed === false
        ? `<div style="margin-top:8px;"><span class="status-chip guest">${escapeHtml(t("attestationUnsigned"))}</span></div>`
        : "";
      area.innerHTML = `
        <div class="glass-card">
          <div style="font-weight:800;font-size:1.05rem;direction:ltr;margin-bottom:6px;">@${escapeHtml(data.username)}</div>
          <p class="muted-note" style="margin:0;">${escapeHtml(msg)}</p>
          ${attBadge}
        </div>`;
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
        ${data.attestation && data.attestation.signed === false ? `<div class="kv-row"><span class="kv-key">Attestation</span><span class="kv-val"><span class="status-chip guest">${escapeHtml(t("attestationUnsigned"))}</span></span></div>` : ""}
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

    const rows = (data.kind === "transaction" || data.type === "transaction")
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
    const a = data && (data.audit || (data.appName ? data : null));
    if (!data || !data.ok || !a) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml((data && data.error) || t("toastError"))}</p></div>`;
      return;
    }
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
    const u = (state.authenticated && state.passport.username) ? state.passport.username : "Pepe08087";
    pre.textContent = t("loading");
    try {
      const res = await fetch(`/api/v1/verify/${encodeURIComponent(u)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      pre.textContent = JSON.stringify(data, null, 2);
    } catch (_) {
      pre.textContent = JSON.stringify({
        ok: false,
        error: t("apiConnectionError"),
        network: (window.PROOFPASS_NET ? window.PROOFPASS_NET.network : "pi-testnet"),
        phase2SorobanReady: false,
        phase2Roadmap: {
          status: "planned",
          label: state.lang === "ar" ? "المرحلة الثانية · مخطط لها" : "Phase 2 · Planned",
          items: ["NIST ML-DSA (Dilithium)", "Soroban Rust/WASM"],
        },
      }, null, 2);
    }
  }

  function showManualCopyFallback(text) {
    const box = document.getElementById("manualCopyBox");
    const field = document.getElementById("manualCopyField");
    const title = document.getElementById("manualCopyTitle");
    if (title) title.textContent = t("manualCopyTitle");
    if (field) {
      field.value = String(text || "");
      field.readOnly = true;
    }
    if (box && box.classList) box.classList.remove("hidden");
    if (field) {
      try {
        if (typeof field.focus === "function") field.focus();
        if (typeof field.select === "function") field.select();
        if (typeof field.setSelectionRange === "function") field.setSelectionRange(0, field.value.length);
      } catch (_) {}
    }
    showToast(t("toastCopyManual"), 4200);
  }

  async function copyText(text) {
    const value = String(text || "");
    if (!value) return { ok: false, manual: false };
    const box = document.getElementById("manualCopyBox");
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(value);
        if (box && box.classList) box.classList.add("hidden");
        showToast(t("toastCopied"), 2600);
        return { ok: true, manual: false };
      } catch (_) {
        showManualCopyFallback(value);
        return { ok: false, manual: true };
      }
    }
    showManualCopyFallback(value);
    return { ok: false, manual: true };
  }


  function formatAppStatusLabel(status) {
    if (status === "verified") return t("statusDomainVerified");
    if (status === "needs_reverification") return t("statusNeedsReverify");
    return t("statusPendingOwnership");
  }

  function renderConnectScanResult(data) {
    const box = document.getElementById("connectScanResult");
    if (!box) return;
    box.classList.remove("hidden");
    if (!data || !data.ok) {
      box.innerHTML = `<p class="muted-note" style="color:#fda4af;">${escapeHtml((data && data.error) || t("toastError"))}</p>`;
      return;
    }
    const mark = (ok) => (ok ? "✓" : "✕");
    const summary = String(t("checksPassedSummary")).replace("{n}", String(data.checksPassed || 0));
    const proveBtnHtml = data.allChecksPassed && !data.alreadyVerified
      ? `<button id="btnStartOwnership" class="btn btn-primary btn-sm" type="button" style="margin-top:10px;width:100%;">${escapeHtml(t("btnProveOwnership"))}</button>`
      : (data.alreadyVerified
          ? `<p class="muted-note" style="color:#34d399;margin-top:8px;">✓ ${escapeHtml(t("statusDomainVerified"))}</p>`
          : "");

    box.innerHTML = `
      <div class="eco-head" style="margin-bottom:6px;">
        <strong>${escapeHtml(data.appName || data.domain)}</strong>
        <span class="pill ${data.allChecksPassed ? "pill-net" : "pill-warn"}">${escapeHtml(summary)}</span>
      </div>
      <div class="kv-row"><span class="kv-key">HTTPS</span><span class="kv-val">${mark(data.httpsOk)}</span></div>
      <div class="kv-row"><span class="kv-key">validation-key.txt</span><span class="kv-val">${mark(data.validationKeyOk)}</span></div>
      <div class="kv-row"><span class="kv-key">Pi SDK</span><span class="kv-val">${mark(data.piSdkOk)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblStatus"))}</span><span class="kv-val">${escapeHtml(formatAppStatusLabel(data.existingStatus || "pending_ownership"))}</span></div>
      ${proveBtnHtml}
    `;

    const proveBtn = document.getElementById("btnStartOwnership");
    if (proveBtn) {
      proveBtn.addEventListener("click", () => startDomainOwnershipChallenge());
    }
  }

  async function runConnectAppScan() {
    const input = document.getElementById("connectAppUrlInput");
    const urlVal = input ? input.value.trim() : "";
    if (!urlVal) {
      showToast(t("toastError"), 2800);
      return { ok: false };
    }
    const stepOwn = document.getElementById("connectStepOwnership");
    const stepDone = document.getElementById("connectStepDone");
    if (stepOwn) stepOwn.classList.add("hidden");
    if (stepDone) stepDone.classList.add("hidden");

    try {
      const res = await fetch("/api/v1/apps/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: urlVal }),
      });
      const data = await res.json();
      state.connectScan = data.ok ? data : null;
      renderConnectScanResult(data);
      return data;
    } catch (_) {
      renderConnectScanResult({ ok: false, error: t("apiConnectionError") });
      return { ok: false };
    }
  }

  async function startDomainOwnershipChallenge() {
    if (!state.connectScan || !state.connectScan.domain) return { ok: false };
    if (!state.authenticated || !state.sessionToken) {
      showToast(t("connectSignInNeeded"), 3600);
      await authenticatePi();
      if (!state.authenticated || !state.sessionToken) return { ok: false, authRequired: true };
    }

    try {
      const res = await fetch("/api/v1/apps/challenge", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.sessionToken}`,
        },
        body: JSON.stringify({ url: state.connectScan.appUrl || state.connectScan.domain }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showToast((data && data.error) || t("toastError"), 4000);
        return data;
      }
      state.connectChallenge = data;
      const stepOwn = document.getElementById("connectStepOwnership");
      const fileBox = document.getElementById("ownershipFilePathBox");
      const tokBox = document.getElementById("ownershipTokenBox");
      const msgBox = document.getElementById("ownershipStatusMsg");
      if (fileBox) fileBox.textContent = data.verificationUrl || data.verificationFilePath;
      if (tokBox) tokBox.textContent = data.verificationToken;
      if (msgBox) msgBox.textContent = "";
      if (stepOwn) stepOwn.classList.remove("hidden");
      return data;
    } catch (_) {
      showToast(t("apiConnectionError"), 3600);
      return { ok: false };
    }
  }

  function renderConnectedAppSuccess(app) {
    state.connectVerifiedApp = app;
    const scanBox = document.getElementById("connectScanResult");
    const stepOwn = document.getElementById("connectStepOwnership");
    const stepDone = document.getElementById("connectStepDone");
    const preview = document.getElementById("connectedBadgePreview");
    const codeBox = document.getElementById("connectedEmbedCode");
    if (scanBox) scanBox.classList.add("hidden");
    if (stepOwn) stepOwn.classList.add("hidden");
    if (stepDone) stepDone.classList.remove("hidden");
    const altLabel = state.lang === "en" ? "✓ Verified Domain by ProofPass" : "✓ نطاق موثّق عبر ProofPass";
    if (preview) {
      preview.innerHTML = `<a href="${escapeHtml(app.verifyPageUrl)}" target="_blank" rel="noopener noreferrer"><img src="${escapeHtml(app.badgeUrl)}?lang=${escapeHtml(state.lang)}" alt="${escapeHtml(altLabel)}" height="36" /></a>`;
    }
    if (codeBox) {
      codeBox.textContent = app.embedHtml;
    }
  }

  async function verifyDomainOwnershipNow() {
    if (!state.connectChallenge || !state.connectChallenge.domain) return { ok: false };
    if (!state.authenticated || !state.sessionToken) {
      showToast(t("connectSignInNeeded"), 3600);
      return { ok: false };
    }
    const msgBox = document.getElementById("ownershipStatusMsg");
    if (msgBox) msgBox.textContent = t("loading");
    try {
      const res = await fetch("/api/v1/apps/verify-ownership", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.sessionToken}`,
        },
        body: JSON.stringify({ domain: state.connectChallenge.domain }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok || !data.app) {
        if (msgBox) msgBox.textContent = (data && data.error) || t("toastError");
        showToast((data && data.error) || t("toastError"), 4200);
        return data;
      }
      renderConnectedAppSuccess(data.app);
      await loadConnectedAppsList();
      showToast(t("connectedDoneTitle"), 3600);
      return data;
    } catch (_) {
      if (msgBox) msgBox.textContent = t("apiConnectionError");
      showToast(t("apiConnectionError"), 3600);
      return { ok: false };
    }
  }

  function renderConnectedAppsList(apps) {
    const container = document.getElementById("connectedAppsDynamicList");
    if (!container) return;
    if (!Array.isArray(apps) || !apps.length) {
      container.innerHTML = "";
      return;
    }
    container.innerHTML = apps.map((app) => {
      const pillClass = app.status === "verified" ? "pill-net" : "pill-warn";
      return `
        <div class="eco-card">
          <div class="eco-head">
            <div class="eco-name">${escapeHtml(app.appName)}</div>
            <span class="pill ${pillClass}">${escapeHtml(formatAppStatusLabel(app.status))}</span>
          </div>
          <div style="display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-top:6px;">
            <span class="mono">${escapeHtml(app.domain)}</span>
            <button class="btn btn-glass btn-sm btn-open-app-verify" data-domain="${escapeHtml(app.domain)}" type="button">${escapeHtml(t("btnOpenVerifyPage"))}</button>
          </div>
        </div>
      `;
    }).join("");
    container.querySelectorAll(".btn-open-app-verify").forEach((btn) => {
      btn.addEventListener("click", () => openPublicAppVerification(btn.getAttribute("data-domain")));
    });
  }

  async function loadConnectedAppsList() {
    const container = document.getElementById("connectedAppsDynamicList");
    if (!container) return [];
    try {
      const res = await fetch("/api/v1/apps");
      if (!res.ok) return [];
      const data = await res.json();
      const apps = (data && data.ok && Array.isArray(data.apps)) ? data.apps : [];
      state.connectedApps = apps;
      renderConnectedAppsList(apps);
      return apps;
    } catch (_) {
      return [];
    }
  }

  function renderPublicAppVerification(app) {
    const body = document.getElementById("publicAppVerifyBody");
    if (!body || !app) return;
    const mark = (ok) => (ok ? "✓" : "✕");
    const pillClass = app.status === "verified" ? "pill-net" : "pill-warn";
    const verifiedDate = app.verifiedAt ? String(app.verifiedAt).slice(0, 10) : "—";
    const expiresDate = app.expiresAt ? String(app.expiresAt).slice(0, 10) : "—";
    body.innerHTML = `
      <div class="eco-head" style="margin-bottom:8px;">
        <strong>${escapeHtml(app.appName)}</strong>
        <span class="pill ${pillClass}">${escapeHtml(formatAppStatusLabel(app.status))}</span>
      </div>
      <div class="badge-preview-box" style="margin-bottom:10px;">
        <img src="${escapeHtml(app.badgeUrl)}?lang=${escapeHtml(state.lang)}" alt="${escapeHtml(formatAppStatusLabel(app.status))}" height="36" />
      </div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="kv-val mono">${escapeHtml(app.domain)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblStatus"))}</span><span class="kv-val">${escapeHtml(formatAppStatusLabel(app.status))}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblVerifiedDate"))}</span><span class="kv-val ltr-num">${escapeHtml(verifiedDate)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblExpiresDate"))}</span><span class="kv-val ltr-num">${escapeHtml(expiresDate)}</span></div>
      <div class="kv-row"><span class="kv-key">HTTPS</span><span class="kv-val">${mark(app.checks && app.checks.httpsOk)}</span></div>
      <div class="kv-row"><span class="kv-key">validation-key.txt</span><span class="kv-val">${mark(app.checks && app.checks.validationKeyOk)}</span></div>
      <div class="kv-row"><span class="kv-key">Pi SDK</span><span class="kv-val">${mark(app.checks && app.checks.piSdkOk)}</span></div>
    `;
  }

  async function openPublicAppVerification(domain) {
    if (!domain) return { ok: false };
    switchTab("ecosystem");
    const card = document.getElementById("publicAppVerifyCard");
    const body = document.getElementById("publicAppVerifyBody");
    if (card) {
      card.classList.remove("hidden");
      if (typeof card.scrollIntoView === "function") {
        card.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
    if (body) body.innerHTML = `<p class="muted-note">${escapeHtml(t("loading"))}</p>`;

    try {
      const res = await fetch(`/api/v1/apps/${encodeURIComponent(domain)}`);
      const data = await res.json();
      if (!res.ok || !data.ok || !data.found || !data.app) {
        state.publicVerifyApp = null;
        if (body) body.innerHTML = `<p class="muted-note">${escapeHtml(t("appNotRegistered"))}</p>`;
        return data;
      }
      state.publicVerifyApp = data.app;
      renderPublicAppVerification(data.app);
      return data;
    } catch (_) {
      if (body) body.innerHTML = `<p class="muted-note">${escapeHtml(t("apiConnectionError"))}</p>`;
      return { ok: false };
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
    document.getElementById("btnVerifyPi").addEventListener("click", () => {
      if (!state.authenticated || !state.passport.username) {
        authenticatePi();
        return;
      }
      if (state.pendingVerificationPayment && state.pendingVerificationPayment.paymentId && state.pendingVerificationPayment.txid) {
        resumePendingVerification();
        return;
      }
      startVerificationPayment();
    });
    document.getElementById("btnCopyVerifyLink").addEventListener("click", () => {
      if (!state.authenticated || !state.passport.username) {
        showToast(t("toastSignInFirst"), 3200);
        return;
      }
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
      copyText(`${origin}/api/v1/verify/${encodeURIComponent((state.authenticated && state.passport.username) ? state.passport.username : "Pepe08087")}`);
    });

    const scanBtn = document.getElementById("btnScanConnectApp");
    if (scanBtn) scanBtn.addEventListener("click", runConnectAppScan);
    const copyTokBtn = document.getElementById("btnCopyOwnershipToken");
    if (copyTokBtn) copyTokBtn.addEventListener("click", () => {
      if (state.connectChallenge && state.connectChallenge.verificationToken) {
        copyText(state.connectChallenge.verificationToken);
      }
    });
    const verifyOwnBtn = document.getElementById("btnVerifyOwnershipNow");
    if (verifyOwnBtn) verifyOwnBtn.addEventListener("click", verifyDomainOwnershipNow);
    const copyBadgeBtn = document.getElementById("btnCopyBadgeHtml");
    if (copyBadgeBtn) copyBadgeBtn.addEventListener("click", () => {
      if (state.connectVerifiedApp && state.connectVerifiedApp.embedHtml) {
        copyText(state.connectVerifiedApp.embedHtml);
      }
    });
    const copyAppUrlBtn = document.getElementById("btnCopyAppVerifyUrl");
    if (copyAppUrlBtn) copyAppUrlBtn.addEventListener("click", () => {
      if (state.connectVerifiedApp && state.connectVerifiedApp.verifyPageUrl) {
        copyText(state.connectVerifiedApp.verifyPageUrl);
      }
    });
    const openPubBtn = document.getElementById("btnOpenPublicAppPage");
    if (openPubBtn) openPubBtn.addEventListener("click", () => {
      if (state.connectVerifiedApp && state.connectVerifiedApp.domain) {
        openPublicAppVerification(state.connectVerifiedApp.domain);
      }
    });
    const closePubBtn = document.getElementById("btnClosePublicApp");
    if (closePubBtn) closePubBtn.addEventListener("click", () => {
      const card = document.getElementById("publicAppVerifyCard");
      if (card) card.classList.add("hidden");
    });
    const closeManualBtn = document.getElementById("btnCloseManualCopy");
    if (closeManualBtn) closeManualBtn.addEventListener("click", () => {
      const box = document.getElementById("manualCopyBox");
      if (box) box.classList.add("hidden");
    });
  }

  async function boot() {
    bindEvents();
    applyLanguage();
    await loadServerConfig();
    await initPiSdk();

    const params = new URLSearchParams(window.location.search);
    await loadConnectedAppsList();
    const verifyUser = params.get("verify");
    const appDomain = params.get("app");
    if (appDomain) {
      openPublicAppVerification(appDomain);
    } else if (verifyUser) {
      switchTab("verify");
      runVerifyLookup(verifyUser);
    }
  }

  boot();
})();
