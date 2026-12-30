(function () {
  const state = {
    lang: typeof window.detectProofPassLanguage === "function"
      ? window.detectProofPassLanguage()
      : (localStorage.getItem("proofpass_lang") === "en" ? "en" : "ar"),
    activeTab: "passport",
    verifyMode: "pioneer",
    verifyRequest: 0,
    verifyResult: null,
    ownershipStatusKey: null,
    publicAppMessage: null,
    openLegalKind: null,
    apiPreviewOffline: false,
    chain: "pi",
    piReady: false,
    piSdkAuthed: false,
    authenticatingPi: false,
    authAttemptSeq: 0,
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
    myApps: null,
    myAppsError: false,
    myAppsRequest: 0,
    expandedMyAppIds: new Set(),
    confirmingRemoveAppId: null,
    passportCardSelectedAppDomain: null,
    passportCardModalContext: null,
    passportRefreshTimer: null,
    scoreUnlockAnim: null,
    publicCredential: null,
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
    const dicts = window.PROOFPASS_I18N || {};
    const dict = dicts[state.lang] || {};
    if (dict[key] !== undefined && dict[key] !== "") return dict[key];
    const enDict = dicts.en || {};
    if (enDict[key] !== undefined && enDict[key] !== "") return enDict[key];
    return key;
  }

  const numberFormatter = new Intl.NumberFormat("en", {
    maximumFractionDigits: 7, useGrouping: false,
  });

  function numberText(value) {
    return numberFormatter.format(value);
  }

  function networkName(network) {
    const key = String(network || "").toLowerCase();
    if (key.includes("stellar")) return t("chainStellarNetwork");
    if (key.includes("testnet")) return t("chainPiTestLabel");
    if (key.includes("mainnet")) return t("chainPiMainLabel");
    return t("networkUnrecorded");
  }

  function credentialTitle(credential) {
    if (credential.title === "Verified Pioneer Passport") return t("credentialIdentityTitle");
    if (credential.title === "Verified Ecosystem Credential") return t("credentialStampTitle");
    return credential.title;
  }

  const ERROR_CODE_I18N_MAP = {
    auth_required: "backendAuth",
    session_expired: "backendAuth",
    rate_limited: "backendRateLimit",
    db_unavailable: "backendUnavailable",
    passport_already_verified: "passportAlreadyVerifiedToast",
    domain_already_certified: "domainAlreadyCertifiedToast",
    credential_not_found: "credentialNotFound",
    invalid_url: "domainScanError",
    ssrf_blocked: "errSsrfBlocked",
    domain_checks_failed: "errDomainChecksFailed",
    domain_already_verified: "domainProofAlready",
    pinet_invalid: "pinetLinkInvalid",
    pinet_conflict: "pinetLinkConflict",
    official_pi_domain: "officialPiConnectBlockedNote",
    payment_cancelled: "toastPaymentCancelled",
    payment_mismatch: "errPaymentMismatch",
    horizon_timeout: "horizonTimeoutError",
    horizon_unavailable: "horizonUnavailableError",
    horizon_not_found: "backendNotFound",
    invalid_asset_query: "invalidAssetQuery",
  };

  function backendErrorKey(status, fallback, data) {
    if (data?.errorCode && ERROR_CODE_I18N_MAP[data.errorCode]) {
      return ERROR_CODE_I18N_MAP[data.errorCode];
    }
    if (status === 401) return "backendAuth";
    if (status === 429) return "backendRateLimit";
    if (status >= 500 || data?.temporaryUnavailable) return "backendUnavailable";
    return fallback;
  }

  function domainErrorKey(status, data) {
    if (data?.crossOriginRedirect) return "domainProofRedirect";
    if (data?.expired || status === 410) return "domainProofExpired";
    if (data?.tokenRefreshed || data?.retryRequired) return "domainProofChanged";
    if (data?.alreadyVerified) return "domainProofAlready";
    if (status === 403) return "domainProofAccount";
    if (status === 404) return "backendNotFound";
    return backendErrorKey(status, "domainProofMissing", data);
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
    const amount = numberText(Number(c.amount_pi || 0));
    if (c.payment_network === "pi-mainnet") return `${amount} ${t("piCurrency")}`;
    if (c.payment_network === "pi-testnet") return `${amount} ${t("testPiCurrency")}`;
    return `${amount} · ${t("networkUnrecorded")}`;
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

  function setButtonBusy(button, busy, labelText) {
    if (!button) return;
    if (busy) {
      if (button.dataset && !button.dataset.idleLabel && button.textContent) {
        button.dataset.idleLabel = button.textContent;
      }
      button.disabled = true;
      button.setAttribute?.("aria-busy", "true");
      button.classList?.add("is-busy");
      const text = labelText || t("loading");
      button.textContent = text;
      if (typeof document.createElement === "function") {
        button.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${escapeHtml(text)}</span>`;
      }
    } else {
      button.disabled = false;
      button.removeAttribute?.("aria-busy");
      button.classList?.remove("is-busy");
      const restore = labelText || (button.dataset && button.dataset.idleLabel) || "";
      if (button.dataset && "idleLabel" in button.dataset) delete button.dataset.idleLabel;
      if (restore) button.textContent = restore;
    }
  }

  function syncVerifyButtonState() {
    const btn = document.getElementById("btnVerifyPi");
    if (!btn) return;
    btn.disabled = Boolean(state.authenticatingPi || (state.completingPayment && state.activePaymentSeq === state.sessionSeq));
  }

  function prefersReducedMotion() {
    try {
      return typeof window !== "undefined" &&
        typeof window.matchMedia === "function" &&
        Boolean(window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    } catch (_) {
      return false;
    }
  }

  function cancelScoreUnlockAnimation() {
    const anim = state.scoreUnlockAnim;
    if (anim && anim.rafId && typeof cancelAnimationFrame === "function") {
      try { cancelAnimationFrame(anim.rafId); } catch (_) {}
    }
    state.scoreUnlockAnim = null;
  }

  function animateTrustScoreUnlock(targetScore) {
    cancelScoreUnlockAnimation();
    const scoreEl = document.getElementById("ppScore");
    const barEl = document.getElementById("ppScoreBar");
    const safeTarget = Math.max(0, Math.min(100, Math.round(Number(targetScore || 0))));
    const targetPct = Math.min(100, Math.max(5, safeTarget));
    if (barEl) {
      barEl.style.width = `${targetPct}%`;
    }
    const reduced = prefersReducedMotion();
    if (barEl && barEl.classList && !reduced) {
      barEl.classList.remove("score-bar-unlocking");
      void barEl.offsetWidth;
      barEl.classList.add("score-bar-unlocking");
      clearTimeout(barEl._unlockBarTimer);
      barEl._unlockBarTimer = setTimeout(() => barEl.classList.remove("score-bar-unlocking"), 740);
    }
    if (!scoreEl) return;
    if (reduced || safeTarget <= 0 || typeof requestAnimationFrame !== "function") {
      scoreEl.textContent = `${numberText(safeTarget)} / ${numberText(100)}`;
      return;
    }
    const duration = 700;
    const nowFn = () => (typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now());
    const startTime = nowFn();
    let lastRendered = -1;
    const animState = { active: true, rafId: null, targetScore: safeTarget };
    state.scoreUnlockAnim = animState;

    const step = (ts) => {
      if (state.scoreUnlockAnim !== animState || !state.authenticated) return;
      const elapsed = Math.max(0, (typeof ts === "number" ? ts : nowFn()) - startTime);
      const progress = Math.min(1, elapsed / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = progress >= 1 ? safeTarget : Math.round(safeTarget * eased);
      if (current !== lastRendered) {
        lastRendered = current;
        scoreEl.textContent = `${numberText(current)} / ${numberText(100)}`;
      }
      if (progress < 1) {
        animState.rafId = requestAnimationFrame(step);
      } else {
        animState.active = false;
        animState.rafId = null;
        if (state.scoreUnlockAnim === animState) state.scoreUnlockAnim = null;
      }
    };

    scoreEl.textContent = `${numberText(0)} / ${numberText(100)}`;
    animState.rafId = requestAnimationFrame(step);
  }

  function triggerPassportUnlockFeedback() {
    // Silent gentle haptic pulse (no audio)
    try {
      if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
        navigator.vibrate(20);
      }
    } catch (_) {}

    const reduced = prefersReducedMotion();
    const cardEl = document.getElementById("passportCard");
    if (cardEl && cardEl.classList && !reduced) {
      cardEl.classList.remove("passport-unlock-reveal", "tier-sheen-sweep");
      void cardEl.offsetWidth;
      cardEl.classList.add("passport-unlock-reveal", "tier-sheen-sweep");
      clearTimeout(cardEl._unlockTimer);
      cardEl._unlockTimer = setTimeout(() => cardEl.classList.remove("passport-unlock-reveal"), 320);
      clearTimeout(cardEl._sheenTimer);
      cardEl._sheenTimer = setTimeout(() => cardEl.classList.remove("tier-sheen-sweep"), 900);
    }

    // 1. Smooth QR reveal (450ms)
    const qrBox = document.getElementById("ppQrContainer");
    const qrWrap = qrBox && typeof qrBox.closest === "function" ? qrBox.closest(".qr-wrap") : null;
    if (qrWrap && qrWrap.classList && !reduced) {
      qrWrap.classList.remove("qr-unlock-reveal");
      void qrWrap.offsetWidth;
      qrWrap.classList.add("qr-unlock-reveal");
      clearTimeout(qrWrap._qrUnlockTimer);
      qrWrap._qrUnlockTimer = setTimeout(() => qrWrap.classList.remove("qr-unlock-reveal"), 490);
    }

    // 2. Animated Trust Score Counter & Progress Bar Fill (700ms)
    animateTrustScoreUnlock(state.passport ? state.passport.trustScore : 0);

    // 3. One-time metallic shine sweep on Silver/Gold rank badge (850ms)
    const badgeEl = document.getElementById("ppBadge");
    if (badgeEl && badgeEl.classList && !reduced) {
      const isMetallic = typeof badgeEl.classList.contains === "function"
        ? (badgeEl.classList.contains("tier-silver") || badgeEl.classList.contains("tier-gold"))
        : /\btier-(silver|gold)\b/.test(String(badgeEl.className || ""));
      if (isMetallic) {
        badgeEl.classList.remove("tier-sheen-sweep");
        void badgeEl.offsetWidth;
        badgeEl.classList.add("tier-sheen-sweep");
        clearTimeout(badgeEl._sheenTimer);
        badgeEl._sheenTimer = setTimeout(() => badgeEl.classList.remove("tier-sheen-sweep"), 900);
      }
    }

    // 4. Biometric unlock pulse ring around #ppFingerprintChip (650ms)
    const fpWrap = document.getElementById("ppFingerprintWrap");
    const fpChip = document.getElementById("ppFingerprintChip");
    if (!reduced) {
      for (const el of [fpWrap, fpChip]) {
        if (el && el.classList) {
          el.classList.remove("fp-unlock-pulse");
          void el.offsetWidth;
          el.classList.add("fp-unlock-pulse");
          clearTimeout(el._fpPulseTimer);
          el._fpPulseTimer = setTimeout(() => el.classList.remove("fp-unlock-pulse"), 700);
        }
      }
    }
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

  function getSessionStorageKey() {
    return `proofpass_session_v1:${getCurrentNetKey()}`;
  }

  function saveBrowserSession(token, piUid) {
    if (!token || typeof sessionStorage === "undefined") return;
    try {
      sessionStorage.setItem(getSessionStorageKey(), JSON.stringify({
        sessionToken: String(token),
        piUid: piUid ? String(piUid) : null,
        savedAt: Date.now(),
      }));
    } catch (_) {}
  }

  function clearBrowserSession() {
    if (typeof sessionStorage === "undefined") return;
    try {
      sessionStorage.removeItem(getSessionStorageKey());
    } catch (_) {}
  }

  function applyAuthenticatedSession(authData) {
    state.authAttemptSeq += 1;
    const seq = resetSessionPaymentState();
    state.authenticated = true;
    state.sessionToken = authData.sessionToken;
    state.piUid = (authData.user && authData.user.uid) || (authData.passport && authData.passport.piUid) || null;
    state.passport = authData.passport;
    saveBrowserSession(state.sessionToken, state.piUid);
    resetPrivateAppState();
    if (state.activeTab === "ecosystem") void loadMyApps();
    if (authData.config && typeof window.applyProofPassConfig === "function") {
      window.applyProofPassConfig(authData.config);
      applyLanguage();
    } else {
      renderPassport();
    }
    return seq;
  }

  async function restoreSavedSession() {
    if (state.authenticated || state.authenticatingPi || typeof sessionStorage === "undefined") return false;
    const myAttempt = state.authAttemptSeq;
    const mySessionSeq = state.sessionSeq;
    const myNet = getCurrentNetKey();
    const myStorageKey = getSessionStorageKey();
    let saved = null;
    try {
      const raw = sessionStorage.getItem(myStorageKey);
      if (raw) saved = JSON.parse(raw);
    } catch (_) {
      saved = null;
    }
    if (!saved || !saved.sessionToken) return false;
    const savedToken = String(saved.sessionToken);

    const isStaleRestore = () => (
      myAttempt !== state.authAttemptSeq ||
      mySessionSeq !== state.sessionSeq ||
      myNet !== getCurrentNetKey() ||
      state.authenticated ||
      state.authenticatingPi
    );

    try {
      const res = await fetch("/api/v1/me/passport", {
        headers: { Authorization: `Bearer ${savedToken}` },
      });
      if (isStaleRestore()) return false;
      const data = await res.json().catch(() => null);
      if (isStaleRestore()) return false;
      if (!res.ok || !data || !data.ok || !data.passport) {
        if (res.status === 401 || res.status === 403 || res.status === 404) {
          let currentSavedToken = null;
          try {
            const curRaw = sessionStorage.getItem(myStorageKey);
            currentSavedToken = curRaw ? (JSON.parse(curRaw) || {}).sessionToken : null;
          } catch (_) {
            currentSavedToken = null;
          }
          if (!isStaleRestore() && (!currentSavedToken || currentSavedToken === savedToken)) {
            clearBrowserSession();
            renderPassport();
          }
        }
        return false;
      }
      const appliedSeq = applyAuthenticatedSession({
        sessionToken: savedToken,
        passport: data.passport,
        user: { uid: saved.piUid || data.passport.piUid || null },
      });
      await restorePendingPaymentsAfterLogin();
      if (appliedSeq !== state.sessionSeq || myNet !== getCurrentNetKey()) return false;
      if (data.passport.username) {
        showToast(String(t("sessionActiveToast")).replace("@{user}", `\u2066@${data.passport.username}\u2069`).replace("{user}", data.passport.username), 2600);
      }
      return true;
    } catch (_) {
      return false;
    }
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
        showToast(t("toastPendingNetworkSaved"), 4200);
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
      showToast(t(backendErrorKey(res.status, "toastError", data)), 4000);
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
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderLangDropdown() {
    const dd = document.getElementById("langDropdown");
    if (!dd) return;
    const langs = Array.isArray(window.PROOFPASS_LANGS) ? window.PROOFPASS_LANGS : [
      { code: "ar", short: "AR", nativeName: "العربية" },
      { code: "en", short: "EN", nativeName: "English" },
    ];
    dd.innerHTML = langs.map((item) => {
      const active = item.code === state.lang;
      return `<button type="button" class="lang-option${active ? " active" : ""}" role="menuitemradio" aria-checked="${active ? "true" : "false"}" data-select-lang="${escapeHtml(item.code)}"><span>${escapeHtml(item.nativeName)}</span><span class="lang-option-code">${active ? "✓ " : ""}${escapeHtml(item.short)}</span></button>`;
    }).join("");
  }

  function closeLangDropdown() {
    const dd = document.getElementById("langDropdown");
    const btn = document.getElementById("btnLang");
    if (dd && dd.classList) dd.classList.add("hidden");
    if (btn && typeof btn.setAttribute === "function") btn.setAttribute("aria-expanded", "false");
  }

  function setLanguage(code) {
    const normalized = typeof window.normalizeProofPassLang === "function"
      ? window.normalizeProofPassLang(code)
      : (code === "en" ? "en" : "ar");
    if (!normalized) return;
    state.lang = normalized;
    try { localStorage.setItem("proofpass_lang", state.lang); } catch (_) {}
    closeLangDropdown();
    applyLanguage();
  }

  function renderLegalModalContent(kind) {
    const titleEl = document.getElementById("legalModalTitle");
    const bodyEl = document.getElementById("legalModalBody");
    if (!bodyEl) return false;
    const legalRoot = window.PROOFPASS_LEGAL && window.PROOFPASS_LEGAL[kind];
    const entry = legalRoot && (legalRoot[state.lang] || legalRoot.en);
    if (!entry) return false;
    if (titleEl) titleEl.textContent = t(kind === "terms" ? "footerTerms" : "footerPrivacy");
    const sectionsHtml = (entry.sections || []).map((s) => `
      <h2>${escapeHtml(s.heading)}</h2>
      ${s.body ? `<p>${escapeHtml(s.body)}</p>` : ""}
      ${Array.isArray(s.bullets) ? `<ul>${s.bullets.map((b) => `<li>${escapeHtml(b)}</li>`).join("")}</ul>` : ""}
    `).join("");
    bodyEl.innerHTML = `
      <h1>${escapeHtml(entry.title)}</h1>
      <p><strong>${escapeHtml(entry.effectiveLabel)}</strong> ${escapeHtml(entry.effectiveDate)}</p>
      <p>${escapeHtml(entry.intro)}</p>
      ${sectionsHtml}
    `;
    bodyEl.setAttribute("dir", state.lang === "ar" ? "rtl" : "ltr");
    return true;
  }

  function applyLanguage() {
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
    if (typeof document.title === "string") document.title = t("pageTitle");
    const langBtn = document.getElementById("btnLang");
    const langLabelEl = langBtn && typeof langBtn.querySelector === "function" ? langBtn.querySelector("[data-i18n='languageSwitch']") : null;
    if (langLabelEl) langLabelEl.textContent = t("languageSwitch");
    else if (langBtn) langBtn.textContent = t("languageSwitch");
    renderLangDropdown();
    const toastEl = document.getElementById("toast");
    if (toastEl) {
      toastEl.classList.remove("show");
      toastEl.textContent = "";
    }
    document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
      el.setAttribute("aria-label", t(el.getAttribute("data-i18n-aria")));
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.setAttribute("placeholder", t(el.getAttribute("data-i18n-placeholder")));
    });
    const connectUrlInput = document.getElementById("connectAppUrlInput");
    if (connectUrlInput) {
      connectUrlInput.placeholder = t("placeholderConnectUrl");
      connectUrlInput.dir = "auto";
    }
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
    updateVerifyPlaceholder();
    renderPassport();
    renderMyApps();
    syncGuideBadgeExample();
    if (state.publicCredential) renderPublicCredential();
    else if (state.verifyResult) renderVerifyResult();
    const stats = state.ecosystemStats;
    if (stats) renderEcosystemStats(stats);
    if (state.apiPreviewOffline) renderOfflineApiPreview();
    renderOwnershipStatus();
    const expiry = document.getElementById("ownershipTokenExpiry");
    if (expiry && state.connectChallenge) expiry.textContent = formatLocalDateTime(state.connectChallenge.tokenExpiresAt);
    if (Array.isArray(state.connectedApps)) {
      renderConnectedAppsList(state.connectedApps);
    }
    const pubCard = document.getElementById("publicAppVerifyCard");
    if (state.publicVerifyApp && pubCard && !pubCard.classList.contains("hidden")) {
      renderPublicAppVerification(state.publicVerifyApp);
    } else if (state.publicAppMessage) {
      document.getElementById("publicAppVerifyBody").textContent = t(state.publicAppMessage);
    }
    const scanBox = document.getElementById("connectScanResult");
    if (state.connectScan && scanBox && !scanBox.classList.contains("hidden")) {
      renderConnectScanResult(state.connectScan);
    }
    const doneBox = document.getElementById("connectStepDone");
    if (state.connectVerifiedApp && doneBox && !doneBox.classList.contains("hidden")) {
      renderConnectedAppSuccess(state.connectVerifiedApp);
    }
    const legalModal = document.getElementById("legalModal");
    if (state.openLegalKind && legalModal && typeof legalModal.classList?.contains === "function" && !legalModal.classList.contains("hidden")) {
      renderLegalModalContent(state.openLegalKind);
    }
    const attModal = document.getElementById("attestationModal");
    if (attModal && typeof attModal.classList?.contains === "function" && !attModal.classList.contains("hidden")) {
      renderAttestationModal();
    }
  }

  function renderEcosystemStats(stats) {
    const values = { statVerified: stats.verifiedPassports, statCreds: stats.totalCredentials, statAudits: stats.totalAudits };
    for (const [id, value] of Object.entries(values)) {
      const field = document.getElementById(id);
      if (field) field.textContent = numberText(value || 0);
    }
  }

  async function loadEcosystemStats() {
    try {
      const res = await fetch("/api/v1/ecosystem");
      const data = await res.json();
      if (data?.ok && data.stats) {
        state.ecosystemStats = data.stats;
        renderEcosystemStats(data.stats);
      }
    } catch (_) {}
  }

  const ACTIVE_TAB_STORAGE_KEY = "proofpass_active_tab_v1";
  const VALID_TABS = new Set(["passport", "verify", "ecosystem"]);

  function saveActiveTab(tab) {
    if (!VALID_TABS.has(tab) || typeof sessionStorage === "undefined") return;
    try {
      sessionStorage.setItem(ACTIVE_TAB_STORAGE_KEY, tab);
    } catch (_) {}
  }

  function readSavedActiveTab() {
    if (typeof sessionStorage === "undefined") return null;
    try {
      const saved = sessionStorage.getItem(ACTIVE_TAB_STORAGE_KEY);
      return VALID_TABS.has(saved) ? saved : null;
    } catch (_) {
      return null;
    }
  }

  function switchTab(tab, options = {}) {
    const nextTab = VALID_TABS.has(tab) ? tab : "passport";
    state.activeTab = nextTab;
    if (!options || !options.skipPersist) saveActiveTab(nextTab);
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    const target = document.getElementById(`tab-${nextTab}`);
    if (target) target.classList.add("active");
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-tab") === nextTab);
    });
    if (nextTab === "ecosystem") {
      loadEcosystemStats();
      tryLiveApi();
      void loadMyApps();
    }
    if (nextTab === "passport") void refreshMyPassport();
  }

  function restoreSavedActiveTabIfNoDeepLink(search = (typeof window !== "undefined" && window.location ? window.location.search : "")) {
    const params = new URLSearchParams(search || "");
    const tabParam = String(params.get("tab") || "").trim().toLowerCase();
    const hasExplicitDeepLink = Boolean(
      params.get("credential") ||
      params.get("app") ||
      params.get("verify") ||
      params.get("connect") === "1" ||
      params.get("connect") === "true" ||
      VALID_TABS.has(tabParam)
    );
    if (hasExplicitDeepLink) return null;
    const savedTab = readSavedActiveTab();
    if (savedTab && savedTab !== state.activeTab) {
      switchTab(savedTab, { skipPersist: true });
      return savedTab;
    }
    return savedTab;
  }

  function getPublicShareOrigin() {
    const host = String((typeof window !== "undefined" && window.location && window.location.hostname) || "").toLowerCase();
    const net = String((typeof window !== "undefined" && window.PROOFPASS_NET && window.PROOFPASS_NET.network) || "").toLowerCase();
    const isMainnetFlag = Boolean(typeof window !== "undefined" && window.PROOFPASS_NET && window.PROOFPASS_NET.isMainnet);

    if (host.includes("proofpass-mainnet") || host === "proofpass5829.pinet.com" || host.endsWith(".proofpass5829.pinet.com")) {
      return "https://proofpass5829.pinet.com";
    }
    if (host.includes("proofpass-testnet") || host === "proofpass5029.pinet.com" || host.endsWith(".proofpass5029.pinet.com")) {
      return "https://proofpass5029.pinet.com";
    }
    if (isMainnetFlag || net === "pi-mainnet" || net === "mainnet") {
      return "https://proofpass5829.pinet.com";
    }
    if (net === "pi-testnet" || net === "testnet") {
      return "https://proofpass5029.pinet.com";
    }
    const rawOrigin = (typeof window !== "undefined" && window.location && window.location.origin) || "";
    if (rawOrigin && rawOrigin !== "null") return rawOrigin;
    return "https://proofpass5029.pinet.com";
  }

  function defangDomain(host) {
    const clean = String(host || "")
      .trim()
      .replace(/^https?:\/\//i, "")
      .replace(/\/.*$/, "");
    if (!clean) return "";
    return clean.replace(/\./g, "[.]");
  }

  function buildPhishingSharePayload(domain) {
    const safeDomain = defangDomain(domain);
    const warningText = String(t("sharePhishingWarningText")).replace("{domain}", safeDomain);
    const origin = getPublicShareOrigin();
    return {
      domain: safeDomain,
      warningText,
      origin,
      fullText: `${warningText}\n${origin}`,
    };
  }

  function getVerifyUrl(username) {
    return `${getPublicShareOrigin()}/?verify=${encodeURIComponent(username)}`;
  }

  function credentialLink(id) {
    return `${getPublicShareOrigin()}/?credential=${encodeURIComponent(id)}`;
  }

  function formatLocalDateOnly(value) {
    const date = value ? new Date(value) : new Date();
    const safe = Number.isFinite(date.getTime()) ? date : new Date();
    const pad = (n) => String(n).padStart(2, "0");
    return `${String(safe.getFullYear()).padStart(4, "0")}-${pad(safe.getMonth() + 1)}-${pad(safe.getDate())}`;
  }

  function drawCanvasRoundedRect(ctx, x, y, w, h, r) {
    const radius = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + radius, y);
    ctx.arcTo(x + w, y, x + w, y + h, radius);
    ctx.arcTo(x + w, y + h, x, y + h, radius);
    ctx.arcTo(x, y + h, x, y, radius);
    ctx.arcTo(x, y, x + w, y, radius);
    ctx.closePath();
  }

  function dataUrlToBlob(dataUrl) {
    try {
      const parts = String(dataUrl || "").split(",");
      if (parts.length < 2) return null;
      const mimeMatch = parts[0].match(/:(.*?);/);
      const mime = mimeMatch ? mimeMatch[1] : "image/png";
      if (typeof atob !== "function" || typeof Blob !== "function") return null;
      const bin = atob(parts[1]);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Blob([bytes], { type: mime });
    } catch (_) {
      return null;
    }
  }

  function drawCanvasTierEmblem(ctx, tier, cx, cy) {
    ctx.save();
    if (tier === "gold") {
      // 5-point luminous gold star
      ctx.beginPath();
      for (let i = 0; i < 10; i++) {
        const angle = -Math.PI / 2 + (i * Math.PI) / 5;
        const rad = i % 2 === 0 ? 11 : 4.8;
        const px = cx + Math.cos(angle) * rad;
        const py = cy + Math.sin(angle) * rad;
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.fillStyle = "#78350f";
      ctx.fill();
      ctx.lineWidth = 1.4;
      ctx.strokeStyle = "#451a03";
      ctx.stroke();
      ctx.beginPath();
      for (let i = 0; i < 10; i++) {
        const angle = -Math.PI / 2 + (i * Math.PI) / 5;
        const rad = i % 2 === 0 ? 6.5 : 3;
        const px = cx + Math.cos(angle) * rad;
        const py = cy + Math.sin(angle) * rad;
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.fillStyle = "#fef08a";
      ctx.fill();
    } else if (tier === "silver_builder" || tier === "silver_node") {
      // Brushed metallic silver medal + ribbon
      ctx.beginPath();
      ctx.moveTo(cx - 4.5, cy + 4);
      ctx.lineTo(cx - 6.5, cy + 12);
      ctx.lineTo(cx, cy + 9.2);
      ctx.lineTo(cx + 6.5, cy + 12);
      ctx.lineTo(cx + 4.5, cy + 4);
      ctx.closePath();
      ctx.fillStyle = "#475569";
      ctx.fill();
      ctx.lineWidth = 1.2;
      ctx.strokeStyle = "#0f172a";
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(cx, cy - 2, 7.5, 0, Math.PI * 2);
      ctx.fillStyle = "#334155";
      ctx.fill();
      ctx.strokeStyle = "#0f172a";
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(cx, cy - 2, 4.3, 0, Math.PI * 2);
      ctx.fillStyle = "#f1f5f9";
      ctx.fill();
    } else if (tier === "blue") {
      // Blue verified shield + checkmark
      ctx.beginPath();
      ctx.moveTo(cx, cy - 10);
      ctx.lineTo(cx - 8.5, cy - 6.2);
      ctx.lineTo(cx - 8.5, cy + 0.5);
      ctx.bezierCurveTo(cx - 8.5, cy + 6.5, cx - 4.5, cy + 9.8, cx, cy + 11.5);
      ctx.bezierCurveTo(cx + 4.5, cy + 9.8, cx + 8.5, cy + 6.5, cx + 8.5, cy + 0.5);
      ctx.lineTo(cx + 8.5, cy - 6.2);
      ctx.closePath();
      ctx.fillStyle = "rgba(56, 189, 248, 0.34)";
      ctx.fill();
      ctx.lineWidth = 1.6;
      ctx.strokeStyle = "#bae6fd";
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(cx - 4, cy + 0.6);
      ctx.lineTo(cx - 1.2, cy + 3.6);
      ctx.lineTo(cx + 4.4, cy - 2.6);
      ctx.lineWidth = 2;
      ctx.strokeStyle = "#ffffff";
      ctx.stroke();
    }
    ctx.restore();
  }

  const OFFICIAL_FP_SVG_PATHS = [
    { d: "M9.2 6.8A10.2 10.2 0 0 1 22.8 6.8", w: 1.35, a: 0.72 },
    { d: "M6.4 13.5C6.4 8.2 10.5 4.8 16 4.8C21.5 4.8 25.6 8.2 25.6 13.5C25.6 17.6 25.1 21.4 23.4 24.8", w: 1.4, a: 0.88 },
    { d: "M7.2 19.6C6.9 17.8 6.7 16.1 6.7 14.4", w: 1.35, a: 0.82 },
    { d: "M9.6 25.4C8.9 22.8 8.7 19.8 8.9 15.2C9.1 10.7 12.1 7.9 16 7.9C19.9 7.9 22.9 10.7 22.9 15.1C22.9 18.8 22.3 22.2 20.6 25.8", w: 1.45, a: 1 },
    { d: "M12.3 26.8C11.6 23.9 11.4 20.4 11.6 15.5C11.7 12.4 13.5 10.7 16 10.7C18.5 10.7 20.2 12.5 20.2 15.4C20.2 18.8 19.6 22.3 17.9 26.4", w: 1.5, a: 1 },
    { d: "M14.7 27.1C14.1 24.2 14.1 20.7 14.2 15.9C14.2 14.3 15 13.4 16 13.4C17 13.4 17.6 14.2 17.6 15.7C17.6 19.2 17 22.7 15.5 26.6", w: 1.5, a: 1 },
    { d: "M16 16.2V21.5", w: 1.5, a: 1 },
  ];

  function drawCanvasFingerprintBadge(ctx, x, y, size) {
    ctx.save();
    ctx.shadowColor = "rgba(34, 211, 238, 0.42)";
    ctx.shadowBlur = 18;
    drawCanvasRoundedRect(ctx, x, y, size, size, 20);
    const chipBg = ctx.createRadialGradient(x + size * 0.32, y + size * 0.24, 4, x + size * 0.5, y + size * 0.5, size * 0.72);
    chipBg.addColorStop(0, "rgba(56, 189, 248, 0.34)");
    chipBg.addColorStop(0.5, "rgba(14, 116, 144, 0.22)");
    chipBg.addColorStop(1, "rgba(7, 13, 30, 0.94)");
    ctx.fillStyle = chipBg;
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = "rgba(56, 189, 248, 0.72)";
    ctx.stroke();
    ctx.restore();

    // Top glass highlight rim
    ctx.save();
    drawCanvasRoundedRect(ctx, x + 3, y + 3, size - 6, size * 0.44, 16);
    const gloss = ctx.createLinearGradient(x, y + 3, x, y + size * 0.48);
    gloss.addColorStop(0, "rgba(255, 255, 255, 0.28)");
    gloss.addColorStop(1, "rgba(255, 255, 255, 0)");
    ctx.fillStyle = gloss;
    ctx.fill();
    ctx.restore();

    // Exact official #ppFingerprintChip SVG paths rendered via Path2D (viewBox 0 0 32 32)
    ctx.save();
    const iconDrawSize = size * (24 / 38);
    const iconOffset = (size - iconDrawSize) / 2;
    const scale = iconDrawSize / 32;
    if (typeof ctx.translate === "function") ctx.translate(x + iconOffset, y + iconOffset);
    if (typeof ctx.scale === "function") ctx.scale(scale, scale);
    const ridgeGrad = ctx.createLinearGradient(4, 3, 28, 29);
    ridgeGrad.addColorStop(0, "#a5f3fc");
    ridgeGrad.addColorStop(0.5, "#22d3ee");
    ridgeGrad.addColorStop(1, "#34d399");
    ctx.strokeStyle = ridgeGrad;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.shadowColor = "rgba(34, 211, 238, 0.55)";
    ctx.shadowBlur = 6;
    if (typeof Path2D === "function") {
      for (const seg of OFFICIAL_FP_SVG_PATHS) {
        ctx.globalAlpha = seg.a;
        ctx.lineWidth = seg.w;
        ctx.stroke(new Path2D(seg.d));
      }
      ctx.globalAlpha = 1;
    }
    ctx.restore();

    // Subtle cyan scan line shimmer
    ctx.save();
    const scanGrad = ctx.createLinearGradient(x + 10, 0, x + size - 10, 0);
    scanGrad.addColorStop(0, "rgba(103, 232, 249, 0)");
    scanGrad.addColorStop(0.5, "rgba(103, 232, 249, 0.85)");
    scanGrad.addColorStop(1, "rgba(103, 232, 249, 0)");
    ctx.strokeStyle = scanGrad;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(x + 10, y + size * 0.56);
    ctx.lineTo(x + size - 10, y + size * 0.56);
    ctx.stroke();
    ctx.restore();
  }

  function formatVerifiedAppShortName(app) {
    const raw = String(app?.appName || app?.app_name || app?.name || "").trim();
    const fallback = normalizeDomainClient(app?.domain || app?.appUrl || app?.app_url || "");
    const source = raw || fallback || "Pi App";
    const base = source.split(/\s*(?:[—–|]|\s+-\s+|-\s+|\s+-)\s*/)[0].trim() || source;
    if (base.length <= 20) return base;
    return `${base.slice(0, 19).trimEnd()}…`;
  }

  function resolveVerifiedAppDisplayHost(app) {
    const pinetRaw = app?.pinet_url || app?.pinetUrl || app?.pinetDomain || app?.pinet_domain || "";
    const pinetHost = normalizeDomainClient(pinetRaw);
    if (pinetHost) return pinetHost;
    return normalizeDomainClient(
      app?.canonical_domain || app?.canonicalDomain || app?.domain || app?.appUrl || app?.app_url || ""
    );
  }

  function getUserVerifiedAppsForCard(passportData) {
    const p = passportData || state.passport || {};
    const ownerUser = String(p.username || "").replace(/^@+/, "").trim().toLowerCase();
    const rawList = Array.isArray(p.verifiedApps)
      ? p.verifiedApps
      : (Array.isArray(state.myApps) ? state.myApps : []);
    const out = [];
    const seen = new Set();
    const nowMs = Date.now();

    for (const app of rawList) {
      if (!app || typeof app !== "object") continue;
      const status = String(app.status || "").trim().toLowerCase();
      if (app.verified === false) continue;
      if (status && status !== "verified") continue;
      if (!status && app.verified !== true) continue;
      const expMs = app.expiresAt ? Date.parse(app.expiresAt) : NaN;
      if (Number.isFinite(expMs) && expMs <= nowMs) continue;
      const appOwner = String(app.ownerUsername || app.owner_username || "").replace(/^@+/, "").trim().toLowerCase();
      if (appOwner && ownerUser && appOwner !== ownerUser) continue;

      const canonicalDomain = normalizeDomainClient(
        app.canonical_domain || app.canonicalDomain || app.domain || app.appUrl || app.app_url || ""
      );
      const displayHost = resolveVerifiedAppDisplayHost(app);
      const key = canonicalDomain || displayHost;
      if (!key || !displayHost || seen.has(key)) continue;
      seen.add(key);

      out.push({
        domain: key,
        shortName: formatVerifiedAppShortName(app),
        displayHost,
        app,
      });
    }
    return out;
  }

  function formatVerifiedAppShareTitle(item) {
    const app = item?.app || item;
    const raw = String(app?.appName || app?.app_name || app?.name || "").trim();
    const fallback = item?.shortName || normalizeDomainClient(app?.domain || app?.appUrl || app?.app_url || "") || "Pi App";
    const source = raw || fallback;
    const base = source.split(/\s*(?:[—–|]|\s+-\s+|-\s+|\s+-)\s*/)[0].trim() || source;
    if (base.length <= 48) return base;
    return `${base.slice(0, 47).trimEnd()}…`;
  }

  function buildPassportCardSharePayload(passportData, options = {}) {
    const p = passportData || state.passportCardModalContext?.passportData || state.passport || {};
    const username = String(p.username || "").replace(/^@+/, "").trim();
    const verifyUrl = getVerifyUrl(username || "Pioneer");
    const verifiedApps = getUserVerifiedAppsForCard(p);
    let featuredApp = options?.featuredApp || null;

    if (!featuredApp && verifiedApps.length > 0) {
      const requestedDomain = normalizeDomainClient(
        options?.selectedAppDomain ?? state.passportCardSelectedAppDomain ?? ""
      );
      if (requestedDomain) {
        featuredApp = verifiedApps.find(
          (item) => item.domain === requestedDomain || item.displayHost === requestedDomain
        ) || null;
      }
      if (!featuredApp && Number.isInteger(options?.selectedAppIndex) && verifiedApps[options.selectedAppIndex]) {
        featuredApp = verifiedApps[options.selectedAppIndex];
      }
      if (!featuredApp) featuredApp = verifiedApps[0];
    }

    if (featuredApp) {
      const displayHost = featuredApp.displayHost || resolveVerifiedAppDisplayHost(featuredApp.app || featuredApp) || featuredApp.domain || "";
      if (displayHost) {
        const appName = formatVerifiedAppShareTitle(featuredApp);
        const appUrl = `https://${displayHost}`;
        const fullText = String(t("shareAppPromoTemplate"))
          .replace("{appName}", appName)
          .replace("{appUrl}", appUrl)
          .replace("{verifyUrl}", verifyUrl);
        return {
          hasAppPromo: true,
          appName,
          appUrl,
          verifyUrl,
          shareText: fullText,
          fullText,
          featuredApp,
        };
      }
    }

    const shareText = `${t("sharePassportText")} (@${username || "Pioneer"})`;
    return {
      hasAppPromo: false,
      appName: null,
      appUrl: null,
      verifyUrl,
      shareText,
      fullText: `${shareText}\n${verifyUrl}`,
      featuredApp: null,
    };
  }

  function userHasVerifiedOwnershipOfApp(domainOrAliases) {
    if (!state.authenticated) return false;
    const aliases = collectAppDomainAliases(domainOrAliases);
    if (!aliases.length) return false;
    const aliasSet = new Set(aliases);
    const verifiedApps = getUserVerifiedAppsForCard(state.passport);
    return verifiedApps.some((item) => (
      (item.domain && aliasSet.has(item.domain)) ||
      (item.displayHost && aliasSet.has(item.displayHost)) ||
      (item.app?.pinetDomain && aliasSet.has(normalizeDomainClient(item.app.pinetDomain))) ||
      (item.app?.pinet_domain && aliasSet.has(normalizeDomainClient(item.app.pinet_domain))) ||
      (item.app?.pinet_url && aliasSet.has(normalizeDomainClient(item.app.pinet_url))) ||
      (item.app?.pinetUrl && aliasSet.has(normalizeDomainClient(item.app.pinetUrl)))
    ));
  }

  function resolveCredentialDisplayHost(cred) {
    if (!cred || typeof cred !== "object") return "";
    const direct = resolveVerifiedAppDisplayHost(cred);
    if (direct && /(^|\.)pinet\.com$/i.test(direct)) return direct;
    const canon = normalizeDomainClient(cred.domain || "");
    if (canon) {
      const pools = [
        ...(Array.isArray(state.myApps) ? state.myApps : []),
        ...(Array.isArray(state.connectedApps) ? state.connectedApps : []),
      ];
      for (const app of pools) {
        if (!app || typeof app !== "object") continue;
        const appCanon = normalizeDomainClient(app.canonical_domain || app.canonicalDomain || app.domain || "");
        if (appCanon && appCanon === canon) {
          const host = resolveVerifiedAppDisplayHost(app);
          if (host) return host;
        }
      }
    }
    return direct || canon || String(cred.domain || "").trim();
  }

  function rescanSecureHttpsUrl(secureUrl) {
    const clean = String(secureUrl || "").trim();
    if (!clean) return;
    const input = document.getElementById("verifyInput");
    if (input) input.value = clean;
    syncVerifyClearButton();
    if (state.verifyMode !== "app") setVerifyMode("app");
    void runVerifyLookup();
  }

  function openEcosystemVerifyOwnership(rawUrl) {
    switchTab("ecosystem");
    const input = document.getElementById("connectAppUrlInput");
    if (input) {
      input.value = String(rawUrl || "").trim();
      try {
        if (typeof input.scrollIntoView === "function") input.scrollIntoView({ behavior: "smooth", block: "center" });
        if (typeof input.focus === "function") input.focus();
      } catch (_) {}
    }
  }

  function truncateCanvasText(ctx, text, maxWidth) {
    const raw = String(text || "");
    if (!raw || maxWidth <= 0) return "";
    if (ctx.measureText(raw).width <= maxWidth) return raw;
    let out = raw;
    while (out.length > 1 && ctx.measureText(`${out}…`).width > maxWidth) {
      out = out.slice(0, -1);
    }
    return `${out.trimEnd()}…`;
  }

  async function generatePassportCardPng(passportData, options = {}) {
    const p = passportData || state.passport || {};
    const username = String(p.username || "").replace(/^@+/, "").trim() || "Pioneer";
    const passportId = String(p.passportId || "PP-XXXX-PI");
    const score = Math.max(0, Math.min(100, Math.round(Number(p.trustScore || 0))));
    const tierInfo = computeClientReputationTier(p);
    const isRtl = state.lang === "ar";
    const shareOrigin = getPublicShareOrigin();
    let publicHost = "proofpass5029.pinet.com";
    try {
      publicHost = new URL(shareOrigin).hostname;
    } catch (_) {}
    const shareUrl = `${shareOrigin}/?verify=${encodeURIComponent(username)}`;
    const dateStamp = formatLocalDateTime(new Date());
    const safeFileUser = username.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 40) || "pioneer";
    const filename = `proofpass-${safeFileUser}.png`;

    const verifiedApps = getUserVerifiedAppsForCard(p);
    let featuredApp = null;
    if (verifiedApps.length > 0) {
      const requestedDomain = normalizeDomainClient(
        options?.selectedAppDomain ?? state.passportCardSelectedAppDomain ?? ""
      );
      if (requestedDomain) {
        featuredApp = verifiedApps.find(
          (item) => item.domain === requestedDomain || item.displayHost === requestedDomain
        ) || null;
      }
      if (!featuredApp && Number.isInteger(options?.selectedAppIndex) && verifiedApps[options.selectedAppIndex]) {
        featuredApp = verifiedApps[options.selectedAppIndex];
      }
      if (!featuredApp) featuredApp = verifiedApps[0];
    }

    const W = 1080;
    const H = 760;
    const canvas = typeof document !== "undefined" && typeof document.createElement === "function"
      ? document.createElement("canvas")
      : null;
    if (!canvas || typeof canvas.getContext !== "function") {
      throw new Error("Canvas unavailable");
    }
    canvas.width = W;
    canvas.height = H;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("Canvas 2D context unavailable");

    // Tier palettes mirroring the in-app .passport-card tiers
    const palettes = {
      gold: {
        border: ["#fef08a", "#fbbf24", "#d97706"],
        glow: "rgba(251, 191, 36, 0.42)",
        pillStops: ["#fef08a", "#fbbf24", "#d97706"],
        pillBorder: "#fef9c3",
        pillText: "#1c1003",
        qrBorder: "#fbbf24",
      },
      silver_builder: {
        border: ["#f8fafc", "#cbd5e1", "#94a3b8"],
        glow: "rgba(226, 232, 240, 0.38)",
        pillStops: ["#f1f5f9", "#94a3b8", "#cbd5e1"],
        pillBorder: "#f8fafc",
        pillText: "#0f172a",
        qrBorder: "#cbd5e1",
      },
      silver_node: {
        border: ["#f8fafc", "#cbd5e1", "#94a3b8"],
        glow: "rgba(226, 232, 240, 0.38)",
        pillStops: ["#f1f5f9", "#94a3b8", "#cbd5e1"],
        pillBorder: "#f8fafc",
        pillText: "#0f172a",
        qrBorder: "#cbd5e1",
      },
      blue: {
        border: ["#7dd3fc", "#38bdf8", "#0284c7"],
        glow: "rgba(56, 189, 248, 0.36)",
        pillStops: ["#0284c7", "#0369a1", "#0ea5e9"],
        pillBorder: "#7dd3fc",
        pillText: "#e0f2fe",
        qrBorder: "#38bdf8",
      },
      unverified: {
        border: ["#94a3b8", "#64748b", "#475569"],
        glow: "rgba(148, 163, 184, 0.22)",
        pillStops: ["#334155", "#1e293b", "#475569"],
        pillBorder: "#94a3b8",
        pillText: "#e2e8f0",
        qrBorder: "#94a3b8",
      },
    };
    const pal = palettes[tierInfo.tier] || palettes.unverified;
    const sans = "system-ui, -apple-system, 'Segoe UI', Roboto, Arial, sans-serif";
    const passportIdSans = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";
    const mono = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

    // 1. Deep navy-to-indigo background + glowing ambient aura
    const bgGrad = ctx.createLinearGradient(0, 0, W, H);
    bgGrad.addColorStop(0, "#050916");
    bgGrad.addColorStop(0.45, "#0d1636");
    bgGrad.addColorStop(0.8, "#161a42");
    bgGrad.addColorStop(1, "#081227");
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, W, H);

    const auraCyan = ctx.createRadialGradient(540, 340, 30, 540, 340, 520);
    auraCyan.addColorStop(0, "rgba(34, 211, 238, 0.2)");
    auraCyan.addColorStop(0.55, "rgba(99, 102, 241, 0.12)");
    auraCyan.addColorStop(1, "rgba(6, 11, 26, 0)");
    ctx.fillStyle = auraCyan;
    ctx.fillRect(0, 0, W, H);

    const auraEmerald = ctx.createRadialGradient(180, 650, 20, 180, 650, 420);
    auraEmerald.addColorStop(0, "rgba(16, 185, 129, 0.22)");
    auraEmerald.addColorStop(1, "rgba(16, 185, 129, 0)");
    ctx.fillStyle = auraEmerald;
    ctx.fillRect(0, 0, W, H);

    // 2. Rounded metallic outer glass Passport frame
    ctx.save();
    ctx.shadowColor = pal.glow;
    ctx.shadowBlur = 36;
    drawCanvasRoundedRect(ctx, 28, 28, W - 56, H - 56, 36);
    const frameBg = ctx.createLinearGradient(28, 28, W - 28, H - 28);
    frameBg.addColorStop(0, "rgba(22, 34, 68, 0.88)");
    frameBg.addColorStop(0.5, "rgba(17, 22, 52, 0.92)");
    frameBg.addColorStop(1, "rgba(10, 22, 44, 0.92)");
    ctx.fillStyle = frameBg;
    ctx.fill();
    const borderGrad = ctx.createLinearGradient(28, 28, W - 28, H - 28);
    borderGrad.addColorStop(0, pal.border[0]);
    borderGrad.addColorStop(0.5, pal.border[1]);
    borderGrad.addColorStop(1, pal.border[2]);
    ctx.lineWidth = 3.2;
    ctx.strokeStyle = borderGrad;
    ctx.stroke();
    ctx.restore();

    // 3. Background artistry inside frame: geometric circuit traces, concentric dotted rings & subtle Pi watermark
    ctx.save();
    drawCanvasRoundedRect(ctx, 28, 28, W - 56, H - 56, 36);
    ctx.clip();

    const traceGrad = ctx.createLinearGradient(28, 28, W - 28, H - 28);
    traceGrad.addColorStop(0, "rgba(56, 189, 248, 0.28)");
    traceGrad.addColorStop(0.5, "rgba(52, 211, 153, 0.2)");
    traceGrad.addColorStop(1, "rgba(139, 92, 246, 0.26)");
    ctx.strokeStyle = traceGrad;
    ctx.lineWidth = 2;
    const traces = [
      [[28, 128], [160, 128], [210, 178], [335, 178]],
      [[28, 210], [120, 210], [172, 262], [280, 262]],
      [[50, 525], [190, 525], [244, 470], [360, 470]],
      [[W - 28, 124], [910, 124], [855, 178], [740, 178]],
      [[W - 28, 250], [945, 250], [890, 305], [780, 305]],
      [[W - 28, 550], [885, 550], [826, 492], [710, 492]],
      [[540, 28], [540, 130], [590, 180]],
      [[540, H - 28], [540, 622], [492, 574]],
    ];
    for (const pts of traces) {
      ctx.beginPath();
      pts.forEach(([px, py], idx) => (idx === 0 ? ctx.moveTo(px, py) : ctx.lineTo(px, py)));
      ctx.stroke();
      const [endX, endY] = pts[pts.length - 1];
      ctx.beginPath();
      ctx.arc(endX, endY, 4.5, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(56, 189, 248, 0.5)";
      ctx.fill();
    }

    // Concentric dotted & solid rings + translucent Pi watermark
    ctx.beginPath();
    ctx.setLineDash?.([8, 8]);
    ctx.arc(540, 355, 146, 0, Math.PI * 2);
    ctx.strokeStyle = "rgba(56, 189, 248, 0.2)";
    ctx.lineWidth = 2.2;
    ctx.stroke();
    ctx.setLineDash?.([]);

    ctx.beginPath();
    ctx.arc(540, 355, 118, 0, Math.PI * 2);
    ctx.strokeStyle = "rgba(52, 211, 153, 0.16)";
    ctx.lineWidth = 1.6;
    ctx.stroke();

    ctx.fillStyle = "rgba(224, 242, 254, 0.08)";
    ctx.font = "700 175px Georgia, serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("π", 540, 364);

    // Secondary top glowing Pi medallion
    const topMedX = isRtl ? 450 : 630;
    ctx.beginPath();
    ctx.arc(topMedX, 142, 46, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(56, 189, 248, 0.07)";
    ctx.fill();
    ctx.strokeStyle = "rgba(56, 189, 248, 0.22)";
    ctx.lineWidth = 1.6;
    ctx.stroke();
    ctx.fillStyle = "rgba(125, 211, 252, 0.18)";
    ctx.font = "700 54px Georgia, serif";
    ctx.fillText("π", topMedX, 146);
    ctx.restore();

    // 4. Full RTL (ar) vs LTR layout coordinates
    const padX = 68;
    const qrColW = 310;
    const idColW = 588;
    const qrColX = isRtl ? padX : (W - padX - qrColW);
    const idColX = isRtl ? (W - padX - idColW) : padX;

    // 4a. QR Column Header: ProofPass PP Shield + Brand + Localized Network Pill
    ctx.save();
    const shieldW = 40;
    const shieldH = 48;
    const brandRowCenterX = qrColX + qrColW / 2;
    ctx.font = `800 30px ${sans}`;
    const brandTextW = ctx.measureText("ProofPass").width;
    const brandGroupW = shieldW + 14 + brandTextW;
    const sx = brandRowCenterX - brandGroupW / 2;
    const sy = 64;

    ctx.beginPath();
    ctx.moveTo(sx + 20, sy);
    ctx.lineTo(sx, sy + 8.5);
    ctx.lineTo(sx, sy + 23);
    ctx.bezierCurveTo(sx, sy + 35, sx + 8.5, sy + 44, sx + 20, sy + shieldH);
    ctx.bezierCurveTo(sx + 31.5, sy + 44, sx + shieldW, sy + 35, sx + shieldW, sy + 23);
    ctx.lineTo(sx + shieldW, sy + 8.5);
    ctx.closePath();
    ctx.fillStyle = "rgba(15, 23, 42, 0.94)";
    ctx.fill();
    const shieldGrad = ctx.createLinearGradient(sx, sy, sx + shieldW, sy + shieldH);
    shieldGrad.addColorStop(0, "#38bdf8");
    shieldGrad.addColorStop(0.55, "#8b5cf6");
    shieldGrad.addColorStop(1, "#34d399");
    ctx.lineWidth = 2.8;
    ctx.strokeStyle = shieldGrad;
    ctx.stroke();
    ctx.fillStyle = "#e0f2fe";
    ctx.font = `800 17px ${sans}`;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("PP", sx + 20, sy + 25);
    ctx.beginPath();
    ctx.arc(sx + 35, sy + 39, 6.5, 0, Math.PI * 2);
    ctx.fillStyle = "#10b981";
    ctx.fill();
    ctx.lineWidth = 1.8;
    ctx.strokeStyle = "#080d1e";
    ctx.stroke();

    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.fillStyle = "#f8fafc";
    ctx.font = `800 30px ${sans}`;
    ctx.fillText("ProofPass", sx + shieldW + 14, sy + 25);
    ctx.restore();

    // Localized Network Pill above QR card (شبكة الاختبار / الشبكة الرئيسية / Testnet / Mainnet)
    const isMainnetNet = Boolean((window.PROOFPASS_NET && window.PROOFPASS_NET.isMainnet) || publicHost.includes("proofpass5829"));
    const localizedNetLabel = String(t("networkBadge") || (isMainnetNet ? "Mainnet" : "Testnet"));
    ctx.font = `700 18px ${sans}`;
    const netTextW = ctx.measureText(localizedNetLabel).width;
    const netPillW = Math.min(qrColW, netTextW + 52);
    const netPillX = qrColX + (qrColW - netPillW) / 2;
    const netPillY = 128;
    drawCanvasRoundedRect(ctx, netPillX, netPillY, netPillW, 38, 19);
    ctx.fillStyle = "rgba(16, 185, 129, 0.18)";
    ctx.fill();
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = "rgba(52, 211, 153, 0.62)";
    ctx.stroke();
    const dotX = isRtl ? (netPillX + netPillW - 20) : (netPillX + 20);
    ctx.beginPath();
    ctx.arc(dotX, netPillY + 19, 5, 0, Math.PI * 2);
    ctx.fillStyle = "#34d399";
    ctx.fill();
    ctx.fillStyle = "#a7f3d0";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(localizedNetLabel, netPillX + netPillW / 2 + (isRtl ? -7 : 7), netPillY + 19, netPillW - 42);

    // 4b. Crisp White Rounded QR Card
    const qrCardY = 196;
    const qrCardH = 380;
    ctx.save();
    ctx.shadowColor = pal.glow;
    ctx.shadowBlur = 28;
    drawCanvasRoundedRect(ctx, qrColX, qrCardY, qrColW, qrCardH, 28);
    ctx.fillStyle = "#ffffff";
    ctx.fill();
    ctx.lineWidth = 3.2;
    ctx.strokeStyle = pal.qrBorder;
    ctx.stroke();
    ctx.restore();

    if (window.ProofPassQR && typeof window.ProofPassQR.encode === "function") {
      const grid = window.ProofPassQR.encode(shareUrl);
      const n = grid.length;
      const quiet = 2;
      const total = n + quiet * 2;
      const qrArea = 264;
      const cell = Math.floor(qrArea / total);
      const drawnSize = cell * total;
      const qrOriginX = qrColX + Math.floor((qrColW - drawnSize) / 2);
      const qrOriginY = qrCardY + 24 + Math.floor((qrArea - drawnSize) / 2);
      ctx.fillStyle = "#090d1f";
      for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
          if (grid[r][c]) {
            ctx.fillRect(qrOriginX + (c + quiet) * cell, qrOriginY + (r + quiet) * cell, cell, cell);
          }
        }
      }
    }

    ctx.fillStyle = "#0f172a";
    ctx.font = `800 22px ${passportIdSans}`;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(passportId, qrColX + qrColW / 2, qrCardY + 336);

    // 4c. Privacy-Masked Bound Wallet Pill underneath white QR card (4+4 format, never full 56-char key)
    const rawMaskedWallet = (p.wallet_bound || p.walletBound)
      ? String(p.wallet_masked || p.walletMasked || "").trim()
      : "";
    const rawBoundWallet = String(p.bound_wallet || p.boundWallet || "").trim().toUpperCase();
    const maskedBoundWallet = /^G[A-Z2-7]{3}\.\.\.[A-Z2-7]{4}$/i.test(rawMaskedWallet)
      ? rawMaskedWallet.toUpperCase()
      : (/^G[A-Z2-7]{55}$/.test(rawBoundWallet) ? `${rawBoundWallet.slice(0, 4)}...${rawBoundWallet.slice(-4)}` : "");
    const boundWalletPillText = maskedBoundWallet ? `${maskedBoundWallet} ✓` : "";
    if (boundWalletPillText) {
      const wpY = 590;
      const wpH = 44;
      const wpCenterY = wpY + wpH / 2;
      ctx.save();
      ctx.font = `800 18.5px ${mono}`;
      const wpTextW = ctx.measureText(boundWalletPillText).width;
      const wpW = Math.min(qrColW, Math.max(220, Math.ceil(wpTextW + 52)));
      const wpX = qrColX + Math.floor((qrColW - wpW) / 2);

      drawCanvasRoundedRect(ctx, wpX, wpY, wpW, wpH, 22);
      const wpBg = ctx.createLinearGradient(wpX, wpY, wpX + wpW, wpY + wpH);
      wpBg.addColorStop(0, "rgba(6, 28, 24, 0.92)");
      wpBg.addColorStop(1, "rgba(10, 44, 34, 0.88)");
      ctx.fillStyle = wpBg;
      ctx.fill();
      ctx.lineWidth = 1.6;
      ctx.strokeStyle = "rgba(52, 211, 153, 0.58)";
      ctx.stroke();

      ctx.fillStyle = "#6ee7b7";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(`\u2066${boundWalletPillText}\u2069`, wpX + wpW / 2, wpCenterY + 0.5, wpW - 24);
      ctx.restore();
    }

    // 5. Identity Stack (Right-aligned in AR RTL, Left-aligned in LTR)
    const idEdgeX = isRtl ? (idColX + idColW) : idColX;
    const idAlign = isRtl ? "right" : "left";

    // Subtitle ("جواز الثقة الرقمي" / localized)
    ctx.textAlign = idAlign;
    ctx.textBaseline = "alphabetic";
    ctx.fillStyle = "#bae6fd";
    ctx.font = `700 21px ${sans}`;
    ctx.fillText(String(t("cardTitle") || "Digital Trust Passport"), idEdgeX, 94, idColW);

    // Large Bold @username (isolated LTR so @ stays on left even in RTL!)
    const handleText = `@${username}`;
    const handleSize = handleText.length > 20 ? 38 : handleText.length > 15 ? 44 : 52;
    ctx.fillStyle = "#ffffff";
    ctx.font = `800 ${handleSize}px ${sans}`;
    ctx.textAlign = idAlign;
    ctx.fillText(`\u2066${handleText}\u2069`, idEdgeX, 160, idColW);

    // Metallic Tier Pill with Vector Emblem Icon inside
    const badgeLabel = p.verified
      ? (tierInfo.badgeText || t("tierBluePioneer"))
      : (t("unverifiedBadge") || "Unverified");
    const hasEmblem = Boolean(p.verified && ["gold", "silver_builder", "silver_node", "blue"].includes(tierInfo.tier));
    ctx.font = `800 21px ${sans}`;
    const badgeTextW = Math.min(idColW - 76, ctx.measureText(badgeLabel).width);
    const pillW = Math.max(200, badgeTextW + (hasEmblem ? 74 : 46));
    const pillH = 46;
    const pillX = isRtl ? (idEdgeX - pillW) : idEdgeX;
    const pillY = 186;

    ctx.save();
    ctx.shadowColor = pal.glow;
    ctx.shadowBlur = 16;
    drawCanvasRoundedRect(ctx, pillX, pillY, pillW, pillH, 23);
    const pillGrad = ctx.createLinearGradient(pillX, pillY, pillX + pillW, pillY + pillH);
    pillGrad.addColorStop(0, pal.pillStops[0]);
    pillGrad.addColorStop(0.5, pal.pillStops[1]);
    pillGrad.addColorStop(1, pal.pillStops[2]);
    ctx.fillStyle = pillGrad;
    ctx.fill();
    ctx.lineWidth = 1.6;
    ctx.strokeStyle = pal.pillBorder;
    ctx.stroke();
    ctx.restore();

    if (hasEmblem) {
      const embX = isRtl ? (pillX + pillW - 28) : (pillX + 28);
      drawCanvasTierEmblem(ctx, tierInfo.tier, embX, pillY + pillH / 2);
    }
    ctx.fillStyle = pal.pillText;
    ctx.font = `800 21px ${sans}`;
    ctx.textAlign = idAlign;
    ctx.textBaseline = "middle";
    const pillTextX = isRtl
      ? (pillX + pillW - (hasEmblem ? 50 : 22))
      : (pillX + (hasEmblem ? 50 : 22));
    ctx.fillText(badgeLabel, pillTextX, pillY + pillH / 2 + 1, pillW - (hasEmblem ? 70 : 40));

    // 5a. Glass Box 1 — Trust Score (subtle Pi watermark + emerald-cyan score + vibrant cyan-to-emerald bar)
    const box1Y = 268;
    const box1H = 144;
    ctx.save();
    drawCanvasRoundedRect(ctx, idColX, box1Y, idColW, box1H, 22);
    ctx.fillStyle = "rgba(6, 10, 26, 0.62)";
    ctx.fill();
    ctx.lineWidth = 1.4;
    ctx.strokeStyle = "rgba(255, 255, 255, 0.13)";
    ctx.stroke();
    ctx.clip();
    // Subtle Pi watermark inside Glass Box 1
    ctx.fillStyle = "rgba(56, 189, 248, 0.08)";
    ctx.font = "700 118px Georgia, serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("π", isRtl ? (idColX + 76) : (idColX + idColW - 76), box1Y + 76);
    ctx.restore();

    const boxPad = 24;
    const box1TextX = isRtl ? (idColX + idColW - boxPad) : (idColX + boxPad);
    ctx.textAlign = idAlign;
    ctx.textBaseline = "alphabetic";
    ctx.fillStyle = "#94a3b8";
    ctx.font = `600 19px ${sans}`;
    ctx.fillText(String(t("trustScoreLabel") || "Trust Score"), box1TextX, box1Y + 38);

    const scoreText = `${numberText(score)} / 100`;
    const scoreGrad = ctx.createLinearGradient(idColX + boxPad, 0, idColX + idColW - boxPad, 0);
    scoreGrad.addColorStop(0, "#38bdf8");
    scoreGrad.addColorStop(0.5, "#22d3ee");
    scoreGrad.addColorStop(1, "#34d399");
    ctx.fillStyle = scoreGrad;
    ctx.font = `800 42px ${sans}`;
    ctx.fillText(`\u2066${scoreText}\u2069`, box1TextX, box1Y + 86);

    const trackX = idColX + boxPad;
    const trackY = box1Y + 106;
    const trackW = idColW - boxPad * 2;
    const trackH = 16;
    drawCanvasRoundedRect(ctx, trackX, trackY, trackW, trackH, 8);
    ctx.fillStyle = "rgba(255, 255, 255, 0.12)";
    ctx.fill();

    const fillW = Math.max(18, Math.round((trackW * Math.min(100, Math.max(5, score))) / 100));
    const fillX = isRtl ? (trackX + trackW - fillW) : trackX;
    ctx.save();
    ctx.shadowColor = "rgba(34, 211, 238, 0.45)";
    ctx.shadowBlur = 14;
    drawCanvasRoundedRect(ctx, fillX, trackY, fillW, trackH, 8);
    const barGrad = ctx.createLinearGradient(fillX, trackY, fillX + fillW, trackY);
    barGrad.addColorStop(0, "#38bdf8");
    barGrad.addColorStop(0.5, "#22d3ee");
    barGrad.addColorStop(1, "#10b981");
    ctx.fillStyle = barGrad;
    ctx.fill();
    ctx.restore();

    // 5b. Glass Box 2 — Passport ID + Verified Attestation + Glowing Cyan 3D Glass Fingerprint Badge
    const box2Y = 432;
    const box2H = 144;
    drawCanvasRoundedRect(ctx, idColX, box2Y, idColW, box2H, 22);
    ctx.fillStyle = "rgba(6, 10, 26, 0.62)";
    ctx.fill();
    ctx.lineWidth = 1.4;
    ctx.strokeStyle = "rgba(255, 255, 255, 0.13)";
    ctx.stroke();

    const fpSize = 78;
    const fpX = isRtl ? (idColX + boxPad) : (idColX + idColW - boxPad - fpSize);
    const fpY = box2Y + Math.floor((box2H - fpSize) / 2);
    drawCanvasFingerprintBadge(ctx, fpX, fpY, fpSize);

    const idTextMaxW = idColW - boxPad * 2 - fpSize - 22;
    ctx.textAlign = idAlign;
    ctx.textBaseline = "alphabetic";
    ctx.fillStyle = "#94a3b8";
    ctx.font = `600 19px ${sans}`;
    ctx.fillText(String(t("passportIdLabel") || "Passport ID"), box1TextX, box2Y + 38, idTextMaxW);

    ctx.fillStyle = "#e0f2fe";
    ctx.font = `800 34px ${passportIdSans}`;
    ctx.fillText(`\u2066${passportId}\u2069`, box1TextX, box2Y + 84, idTextMaxW);

    if (p.verified) {
      const attLabel = String(t("verifiedAttestationSub") || "✓ Verified Attestation").replace(/^✓\s*/, "").trim();
      ctx.fillStyle = "#34d399";
      ctx.font = `700 20px ${sans}`;
      const checkWidth = ctx.measureText("✓").width;
      const checkGap = 8;
      if (isRtl) {
        // Draw ✓ explicitly to the RIGHT of بصمة إثبات (reading right-to-left)
        ctx.textAlign = "right";
        ctx.fillText("✓", box1TextX, box2Y + 118);
        ctx.fillText(attLabel, box1TextX - checkWidth - checkGap, box2Y + 118, idTextMaxW - checkWidth - checkGap);
      } else {
        // Draw ✓ explicitly to the LEFT of Attested (reading left-to-right)
        ctx.textAlign = "left";
        ctx.fillText("✓", box1TextX, box2Y + 118);
        ctx.fillText(attLabel, box1TextX + checkWidth + checkGap, box2Y + 118, idTextMaxW - checkWidth - checkGap);
      }
    }

    // 5c. Verified-App Showcase Pill Strip (ONLY when user owns 1+ ownership-verified app; no +N count badge)
    if (featuredApp) {
      const stripX = idColX;
      const stripY = 590;
      const stripW = idColW;
      const stripH = 44;
      const stripCenterY = stripY + stripH / 2;

      ctx.save();
      drawCanvasRoundedRect(ctx, stripX, stripY, stripW, stripH, 22);
      const stripBg = ctx.createLinearGradient(stripX, stripY, stripX + stripW, stripY + stripH);
      stripBg.addColorStop(0, "rgba(6, 14, 30, 0.84)");
      stripBg.addColorStop(1, "rgba(8, 28, 38, 0.82)");
      ctx.fillStyle = stripBg;
      ctx.fill();
      ctx.lineWidth = 1.4;
      ctx.strokeStyle = "rgba(52, 211, 153, 0.45)";
      ctx.stroke();

      const dotR = 4.5;
      const dotGap = 11;
      const innerMaxW = stripW - 44;
      const nameFont = `800 18.5px ${sans}`;
      const sepFont = `700 18px ${sans}`;
      const hostFont = `700 17.5px ${mono}`;
      const sepText = " • ";

      ctx.font = sepFont;
      const sepW = ctx.measureText(sepText).width;
      ctx.font = nameFont;
      const maxNameW = Math.min(innerMaxW * 0.44, innerMaxW - dotR * 2 - dotGap - sepW - 90);
      const renderedName = truncateCanvasText(ctx, featuredApp.shortName, Math.max(60, maxNameW));
      const nameW = ctx.measureText(renderedName).width;

      ctx.font = hostFont;
      const maxHostW = Math.max(70, innerMaxW - (dotR * 2 + dotGap + nameW + sepW));
      const renderedHost = truncateCanvasText(ctx, featuredApp.displayHost, maxHostW);
      const hostW = ctx.measureText(renderedHost).width;

      const totalGroupW = dotR * 2 + dotGap + nameW + sepW + hostW;
      let cursorX = stripX + (stripW - totalGroupW) / 2;

      // Glowing emerald dot
      ctx.save();
      ctx.shadowColor = "rgba(52, 211, 153, 0.9)";
      ctx.shadowBlur = 10;
      ctx.beginPath();
      ctx.arc(cursorX + dotR, stripCenterY, dotR, 0, Math.PI * 2);
      ctx.fillStyle = "#34d399";
      ctx.fill();
      ctx.restore();
      cursorX += dotR * 2 + dotGap;

      // Single centered line: bold white app name + " • " + cyan display host
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.font = nameFont;
      ctx.fillStyle = "#ffffff";
      ctx.fillText(`\u2066${renderedName}\u2069`, cursorX, stripCenterY + 0.5);
      cursorX += nameW;

      ctx.font = sepFont;
      ctx.fillStyle = "#94a3b8";
      ctx.fillText(sepText, cursorX, stripCenterY + 0.5);
      cursorX += sepW;

      ctx.font = hostFont;
      ctx.fillStyle = "#67e8f9";
      ctx.fillText(`\u2066${renderedHost}\u2069`, cursorX, stripCenterY + 0.5);
      ctx.restore();
    }

    // 6. Clean Footer Bar: Public PiNet host (never workers.dev) + unified local timestamp YYYY-MM-DD • HH:MM
    const hasLowerStrip = Boolean(featuredApp || boundWalletPillText);
    const footerLineY = hasLowerStrip ? 652 : 622;
    const footerTextY = hasLowerStrip ? 690 : 668;
    ctx.strokeStyle = "rgba(148, 163, 184, 0.24)";
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.moveTo(padX, footerLineY);
    ctx.lineTo(W - padX, footerLineY);
    ctx.stroke();

    ctx.textBaseline = "middle";
    ctx.textAlign = "left";
    ctx.fillStyle = "#7dd3fc";
    ctx.font = `700 21px ${mono}`;
    ctx.fillText(publicHost, padX, footerTextY);

    ctx.textAlign = "right";
    ctx.fillStyle = "#94a3b8";
    ctx.font = `700 21px ${mono}`;
    ctx.fillText(dateStamp, W - padX, footerTextY);

    const dataUrl = canvas.toDataURL("image/png");
    const blob = dataUrlToBlob(dataUrl);
    let file = null;
    if (blob && typeof File === "function") {
      try {
        file = new File([blob], filename, { type: "image/png" });
      } catch (_) {}
    }

    return {
      dataUrl,
      blob,
      file,
      filename,
      width: W,
      height: H,
      shareUrl,
      publicHost,
      dateStamp,
      isRtl,
      verifiedApps,
      featuredApp,
    };
  }

  function triggerAnchorDownload(href, filename) {
    if (!href || typeof document === "undefined" || typeof document.createElement !== "function") return false;
    const temp = document.createElement("a");
    temp.href = href;
    if (filename) temp.setAttribute?.("download", filename);
    temp.rel = "noopener noreferrer";
    if (temp.style) temp.style.display = "none";
    const body = document.body;
    if (body && typeof body.appendChild === "function") body.appendChild(temp);
    if (typeof temp.click === "function") temp.click();
    if (body && typeof body.removeChild === "function") body.removeChild(temp);
    return true;
  }

  async function downloadPassportCardViaHttps(cardResult, buttonEl) {
    if (!cardResult || !cardResult.dataUrl) return { ok: false };
    const safeFilename = cardResult.filename || "proofpass-card.png";
    if (buttonEl && buttonEl.dataset?.downloading === "1") return { ok: false, busy: true };
    if (buttonEl && buttonEl.dataset) buttonEl.dataset.downloading = "1";
    if (buttonEl) {
      buttonEl.setAttribute?.("aria-disabled", "true");
      setButtonBusy(buttonEl, true, t("btnDownloadCardPng"));
    }
    try {
      const res = await fetch("/api/v1/passport/card-prepare", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ png_base64: cardResult.dataUrl, filename: safeFilename }),
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data && data.ok && data.download_path) {
        const origin = (typeof window !== "undefined" && window.location && window.location.origin && window.location.origin !== "null")
          ? window.location.origin
          : getPublicShareOrigin();
        const downloadUrl = `${origin}${data.download_path}`;
        triggerAnchorDownload(downloadUrl, data.filename || safeFilename);
        return { ok: true, downloadUrl, download_path: data.download_path };
      }
      throw new Error("prepare_failed");
    } catch (_) {
      triggerAnchorDownload(cardResult.dataUrl, safeFilename);
      showToast(t("toastError"), 3400);
      return { ok: false, fallback: true };
    } finally {
      if (buttonEl && buttonEl.dataset) delete buttonEl.dataset.downloading;
      if (buttonEl) {
        buttonEl.removeAttribute?.("aria-disabled");
        setButtonBusy(buttonEl, false, t("btnDownloadCardPng"));
      }
    }
  }

  function applyPassportCardPreview(cardResult) {
    const img = document.getElementById("passportCardPreviewImg");
    const dl = document.getElementById("btnDownloadPassportPng");
    if (img && cardResult?.dataUrl) {
      img.src = cardResult.dataUrl;
    }
    if (dl && cardResult?.dataUrl) {
      dl.href = cardResult.dataUrl;
      dl.setAttribute?.("download", cardResult.filename || "proofpass-passport.png");
      dl.onclick = (ev) => {
        if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
        void downloadPassportCardViaHttps(cardResult, dl);
      };
    }
  }

  function renderPassportCardAppSelector(verifiedApps, activeDomain) {
    const selector = document.getElementById("passportCardAppSelector");
    if (!selector) return;
    const list = Array.isArray(verifiedApps) ? verifiedApps : [];
    if (list.length < 2) {
      selector.classList?.add("hidden");
      selector.innerHTML = "";
      selector.onclick = null;
      return;
    }
    const activeKey = normalizeDomainClient(activeDomain || list[0].domain);
    selector.classList?.remove("hidden");
    selector.innerHTML = list.map((item, idx) => {
      const isActive = item.domain === activeKey || (idx === 0 && !list.some((x) => x.domain === activeKey));
      return `<button type="button" class="passport-card-app-pill${isActive ? " active" : ""}" role="tab" aria-selected="${isActive ? "true" : "false"}" data-card-app-domain="${escapeHtml(item.domain)}" data-card-app-index="${idx}"><span class="passport-card-app-pill-dot" aria-hidden="true"></span><span>${escapeHtml(item.shortName)}</span></button>`;
    }).join("");
    selector.onclick = (ev) => {
      const target = ev && ev.target;
      const btn = target && typeof target.closest === "function"
        ? target.closest("[data-card-app-domain]")
        : null;
      const domain = btn && typeof btn.getAttribute === "function"
        ? btn.getAttribute("data-card-app-domain")
        : null;
      if (domain) void selectPassportCardApp(domain);
    };
  }

  async function selectPassportCardApp(domainOrIndex) {
    const ctx = state.passportCardModalContext;
    const passportData = ctx?.passportData || state.passport;
    const verifiedApps = getUserVerifiedAppsForCard(passportData);
    if (!verifiedApps.length) return null;
    let chosen = null;
    if (typeof domainOrIndex === "number" && verifiedApps[domainOrIndex]) {
      chosen = verifiedApps[domainOrIndex];
    } else {
      const key = normalizeDomainClient(domainOrIndex);
      chosen = verifiedApps.find((item) => item.domain === key || item.displayHost === key) || verifiedApps[0];
    }
    state.passportCardSelectedAppDomain = chosen.domain;
    const nextCard = await generatePassportCardPng(passportData, { selectedAppDomain: chosen.domain });
    if (ctx) ctx.activeCard = nextCard;
    applyPassportCardPreview(nextCard);
    renderPassportCardAppSelector(nextCard.verifiedApps, chosen.domain);
    return nextCard;
  }

  async function sharePassportCardLink(options = {}) {
    const ctx = state.passportCardModalContext;
    const passportData = options?.passportData || ctx?.passportData || state.passport;
    if ((!state.authenticated && !options?.passportData) || !passportData?.username) {
      showToast(t("toastSignInFirst"), 3200);
      return { ok: false, reason: "unauthenticated" };
    }
    const payload = buildPassportCardSharePayload(passportData, {
      selectedAppDomain: options?.selectedAppDomain ?? state.passportCardSelectedAppDomain,
      featuredApp: options?.featuredApp ?? null,
    });

    if (typeof window.Pi !== "undefined" && typeof window.Pi.openShareDialog === "function") {
      try {
        window.Pi.openShareDialog(t("brandName"), payload.fullText);
        return { ok: true, via: "pi_share", payload };
      } catch (_) {}
    }

    if (typeof navigator !== "undefined" && typeof navigator.share === "function") {
      try {
        const shareData = payload.hasAppPromo
          ? { title: t("brandName"), text: payload.fullText }
          : { title: t("brandName"), text: payload.shareText, url: payload.verifyUrl };
        await navigator.share(shareData);
        return { ok: true, via: "web_share", payload };
      } catch (err) {
        if (err && err.name === "AbortError") {
          return { ok: false, aborted: true, payload };
        }
      }
    }

    const copyToast = payload.hasAppPromo ? t("toastShareMessageCopied") : t("toastShareLinkCopied");
    const copyRes = await copyText(payload.fullText, copyToast);
    return {
      ok: copyRes.ok,
      manual: copyRes.manual,
      via: copyRes.ok ? "clipboard" : "manual_copy",
      payload,
    };
  }

  function openPassportCardPreviewModal(cardResult, onShareLinkFallback, passportData) {
    const modal = document.getElementById("passportCardModal");
    const shareLinkBtn = document.getElementById("btnSharePassportLinkFallback");
    const targetPassport = passportData || state.passport;
    const verifiedApps = Array.isArray(cardResult?.verifiedApps)
      ? cardResult.verifiedApps
      : getUserVerifiedAppsForCard(targetPassport);
    const activeDomain = cardResult?.featuredApp?.domain || verifiedApps[0]?.domain || null;
    state.passportCardSelectedAppDomain = activeDomain;
    state.passportCardModalContext = {
      passportData: targetPassport,
      activeCard: cardResult,
      onShareLinkFallback: typeof onShareLinkFallback === "function" ? onShareLinkFallback : null,
    };
    applyPassportCardPreview(cardResult);
    renderPassportCardAppSelector(verifiedApps, activeDomain);
    if (shareLinkBtn) {
      shareLinkBtn.onclick = () => {
        if (modal && modal.classList) modal.classList.add("hidden");
        if (typeof onShareLinkFallback === "function") {
          onShareLinkFallback();
        } else {
          void sharePassportCardLink();
        }
      };
    }
    if (modal && modal.classList) modal.classList.remove("hidden");
  }

  function formatLocalDateTime(value) {
    const date = new Date(value || "");
    if (!Number.isFinite(date.getTime())) return "—";
    const pad = (n) => String(n).padStart(2, "0");
    const year = String(date.getFullYear()).padStart(4, "0");
    const month = pad(date.getMonth() + 1);
    const day = pad(date.getDate());
    const hours = pad(date.getHours());
    const minutes = pad(date.getMinutes());
    return `${year}-${month}-${day} • ${hours}:${minutes}`;
  }

  function displayDate(value, dateOnly = false) {
    if (!dateOnly) return formatLocalDateTime(value);
    const date = new Date(value || "");
    if (!Number.isFinite(date.getTime())) return "—";
    return new Intl.DateTimeFormat(state.lang, {
      numberingSystem: "latn",
      year: "numeric",
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    }).format(date);
  }

  function renderScoreDetails(details) {
    const panel = document.getElementById("scoreDetails");
    if (!panel) return;
    panel.classList.toggle("hidden", !details);
    clearTimeout(state.passportRefreshTimer);
    if (!details) return;
    const row = (key, value) => `<div class="kv-row"><span class="kv-key">${escapeHtml(t(key))}</span><bdi class="kv-val" dir="ltr">${escapeHtml(value)}</bdi></div>`;
    document.getElementById("scoreDetailsBody").innerHTML = `
      ${row("scoreBaseLabel", numberText(details.baseScore))}
      ${row("scoreDomainLabel", `+${numberText(details.domainBonus)}`)}
      ${row("scoreNodeLabel", `+${numberText(details.nodeBonus || 0)}`)}
      ${row("scoreTotalLabel", `${numberText(details.total)} / ${numberText(details.scale || 100)}`)}
      ${row("scoreLimitLabel", numberText(details.cap))}
      <p class="muted-note">${escapeHtml(t("scoreRuleHelp"))}</p>
      ${details.historyIncomplete ? `<p class="muted-note">${escapeHtml(t("scoreHistoryNote"))}</p>` : ""}`;
    const timeToExpiry = Date.parse(details.domainOwnershipExpiresAt) - Date.now();
    if (timeToExpiry > 0) {
      state.passportRefreshTimer = setTimeout(refreshMyPassport, Math.min(timeToExpiry + 250, 2_147_483_647));
    }
  }

  function normalizeDomainClient(raw) {
    let s = String(raw || "").trim();
    if (!s) return "";
    if (!/^https?:\/\//i.test(s)) s = `https://${s}`;
    try {
      return new URL(s).hostname.toLowerCase();
    } catch (_) {
      return s.toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    }
  }

  function collectAppDomainAliases(domainsOrSingle) {
    const rawList = Array.isArray(domainsOrSingle) ? domainsOrSingle : [domainsOrSingle];
    const aliasSet = new Set();
    for (const item of rawList) {
      const n = normalizeDomainClient(item);
      if (n) aliasSet.add(n);
    }
    if (!aliasSet.size) return [];
    const appSources = [
      ...(Array.isArray(state.myApps) ? state.myApps : []),
      ...(Array.isArray(state.connectedApps) ? state.connectedApps : []),
    ];
    for (const app of appSources) {
      if (!app) continue;
      const appDomain = normalizeDomainClient(app.domain || app.appUrl || "");
      const appPinet = normalizeDomainClient(app.pinetDomain || app.pinet_domain || app.pinetUrl || app.pinet_url || "");
      if ((appDomain && aliasSet.has(appDomain)) || (appPinet && aliasSet.has(appPinet))) {
        if (appDomain) aliasSet.add(appDomain);
        if (appPinet) aliasSet.add(appPinet);
      }
    }
    return [...aliasSet];
  }

  function findUserDomainCertificate(domainOrAliases) {
    const aliases = collectAppDomainAliases(domainOrAliases);
    if (!aliases.length || !state.authenticated || !state.passport) return null;
    const aliasSet = new Set(aliases);
    const creds = Array.isArray(state.passport.credentials) ? state.passport.credentials : [];
    return creds.find((c) => c && c.type === "credential_stamp" && aliasSet.has(normalizeDomainClient(c.domain || ""))) || null;
  }

  function computeClientReputationTier(passport) {
    const p = passport || {};
    const details = p.trustScoreDetails || {};
    const serverTier = p.reputationTier || details.reputationTier || null;
    const verified = Boolean(p.verified);
    const score = Number(p.trustScore ?? details.total ?? 0);
    const domainBonus = Number(details.domainBonus || 0);
    const nodeBonus = Number(details.nodeBonus || 0);
    const appsCount = Number(
      p.verifiedAppsCount ??
      details.verifiedAppsCount ??
      serverTier?.verifiedAppsCount ??
      (domainBonus > 0 ? 1 : 0)
    );

    if (!verified || score < 85) {
      return {
        tier: "unverified",
        cardClass: "",
        badgeClass: "",
        badgeText: "",
        verifiedAppsCount: appsCount,
        isGoldPartner: false,
        hasFreeScoreRefresh: false,
      };
    }

    const resolvedTier = serverTier?.tier || (
      score >= 95 || (domainBonus > 0 && nodeBonus > 0)
        ? "gold"
        : score >= 90
          ? (appsCount > 0 || domainBonus > 0 ? "silver_builder" : "silver_node")
          : "blue"
    );

    if (resolvedTier === "gold") {
      return {
        tier: "gold",
        cardClass: "tier-gold",
        badgeClass: "tier-gold",
        badgeText: t("tierGoldPartner"),
        verifiedAppsCount: Math.max(1, appsCount),
        isGoldPartner: true,
        hasFreeScoreRefresh: true,
      };
    }
    if (resolvedTier === "silver_builder") {
      const n = Math.max(1, appsCount);
      const tpl = n === 1 ? t("tierSilverBuilderSingle") : t("tierSilverBuilderPlural");
      return {
        tier: "silver_builder",
        cardClass: "tier-silver",
        badgeClass: "tier-silver",
        badgeText: String(tpl).replace("{n}", numberText(n)),
        verifiedAppsCount: n,
        isGoldPartner: false,
        hasFreeScoreRefresh: true,
      };
    }
    if (resolvedTier === "silver_node") {
      return {
        tier: "silver_node",
        cardClass: "tier-silver",
        badgeClass: "tier-silver",
        badgeText: t("tierSilverNode"),
        verifiedAppsCount: 0,
        isGoldPartner: false,
        hasFreeScoreRefresh: false,
      };
    }
    return {
      tier: "blue",
      cardClass: "tier-blue",
      badgeClass: "tier-blue",
      badgeText: t("tierBluePioneer"),
      verifiedAppsCount: appsCount,
      isGoldPartner: false,
      hasFreeScoreRefresh: false,
    };
  }

  function buildGoldPartnerBadgeMarkup(username) {
    const origin = window.location.origin && window.location.origin !== "null"
      ? window.location.origin
      : ((window.PROOFPASS_NET && window.PROOFPASS_NET.isMainnet)
          ? "https://proofpass-mainnet.hriguisofiane.workers.dev"
          : "https://proofpass-testnet.hriguisofiane.workers.dev");
    const safeUser = encodeURIComponent(username);
    const verifyHref = getVerifyUrl(username);
    const svgSrc = `${origin}/api/v1/badge/partner/${safeUser}.svg?lang=${encodeURIComponent(state.lang)}`;
    return `<a href="${escapeHtml(verifyHref)}" target="_blank" rel="noopener noreferrer"><img src="${escapeHtml(svgSrc)}" alt="${escapeHtml(t("tierGoldPartner"))}" height="38" /></a>`;
  }

  function getTierEmblemSvg(tier) {
    if (tier === "gold") {
      return `<svg class="tier-emblem-icon" viewBox="0 0 20 20" fill="none" aria-hidden="true"><path d="M10 1.8L12.55 6.95L18.25 7.78L14.12 11.8L15.1 17.48L10 14.8L4.9 17.48L5.88 11.8L1.75 7.78L7.45 6.95L10 1.8Z" fill="#78350f" stroke="#451a03" stroke-width="1.1" stroke-linejoin="round"/><path d="M10 4.2L11.7 7.6L15.5 8.15L12.75 10.82L13.4 14.6L10 12.82L6.6 14.6L7.25 10.82L4.5 8.15L8.3 7.6L10 4.2Z" fill="#fef08a"/></svg>`;
    }
    if (tier === "silver_builder" || tier === "silver_node") {
      return `<svg class="tier-emblem-icon" viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="8.2" r="5.4" fill="#334155" stroke="#0f172a" stroke-width="1.2"/><circle cx="10" cy="8.2" r="3.4" fill="#e2e8f0"/><path d="M7.2 12.8L5.8 18.2L10 16.2L14.2 18.2L12.8 12.8" fill="#475569" stroke="#0f172a" stroke-width="1" stroke-linejoin="round"/></svg>`;
    }
    if (tier === "blue") {
      return `<svg class="tier-emblem-icon" viewBox="0 0 20 20" fill="none" aria-hidden="true"><path d="M10 2L3.5 4.8V9.6C3.5 13.9 6.3 17.6 10 18.8C13.7 17.6 16.5 13.9 16.5 9.6V4.8L10 2Z" fill="rgba(56,189,248,0.28)" stroke="#7dd3fc" stroke-width="1.3"/><path d="M7.2 10.2L9.1 12.1L13.1 8.1" stroke="#e0f2fe" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    }
    return "";
  }

  function applyRankBadgeElement(badgeEl, badgeClass, badgeText, tier) {
    if (!badgeEl) return;
    badgeEl.className = `status-chip ${badgeClass}`.trim();
    badgeEl.textContent = badgeText;
    const emblem = getTierEmblemSvg(tier);
    if (emblem && typeof document.createElement === "function") {
      badgeEl.innerHTML = `${emblem}<span>${escapeHtml(badgeText)}</span>`;
    }
  }

  function selectPassportAttestationCredential(passport) {
    const creds = Array.isArray(passport?.credentials) ? passport.credentials : [];
    const withHash = creds.filter((c) => c && (c.proof_hash || c.proofHash));
    if (!withHash.length) return null;
    const passportCred = withHash.find((c) => {
      const hasDomain = Boolean(String(c.domain || c.app_domain || "").trim());
      return c.type === "identity_verify" || (!hasDomain && c.type !== "credential_stamp");
    });
    if (passportCred) return passportCred;
    const domainless = withHash.find((c) => !String(c.domain || c.app_domain || "").trim());
    if (domainless) return domainless;
    return withHash[0];
  }

  function getPassportAttestationInfo(passport) {
    const p = passport || {};
    const cred = selectPassportAttestationCredential(p);
    return {
      credential: cred,
      proofHash: (cred && (cred.proof_hash || cred.proofHash)) || p.proofHash || p.pqHashSha512 || "",
      verifiedAt: p.verifiedAt || (cred && (cred.issued_at || cred.issuedAt)) || "",
    };
  }

  function renderAttestationModal() {
    const bodyEl = document.getElementById("attestationModalBody");
    const titleEl = document.getElementById("attestationModalTitle");
    if (!bodyEl) return;
    if (titleEl) titleEl.textContent = t("attestationModalTitle");
    const p = state.passport || {};
    const isAuth = Boolean(state.authenticated && p.username);
    const isVerified = Boolean(isAuth && p.verified);
    const attInfo = getPassportAttestationInfo(p);
    const fullHash = attInfo.proofHash;
    const passportId = isAuth ? (p.passportId || "PP-0000-PI") : "PP-XXXX-PI";

    if (!isVerified || !fullHash) {
      bodyEl.innerHTML = `
        <div class="attestation-status-wrap"><span class="status-chip guest">${escapeHtml(t("attestationModalStatusUnverified"))}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("passportIdLabel"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(passportId)}</span></div>
        <p class="muted-note" style="margin-top:10px;">${escapeHtml(t("attestationModalUnverifiedNote"))}</p>
      `;
      return;
    }

    bodyEl.innerHTML = `
      <div class="attestation-status-wrap"><span class="status-chip verified">${escapeHtml(t("attestationModalStatusVerified"))}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("passportIdLabel"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(passportId)}</span></div>
      <div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("attestationModalVerifiedAt"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(formatLocalDateTime(attInfo.verifiedAt))}</span></div>
      <div class="metric-label" style="margin-top:12px;">${escapeHtml(t("attestationModalHashLabel"))}</div>
      <div id="attestationFullHash" class="attestation-hash-box" dir="ltr">${escapeHtml(fullHash)}</div>
      <p class="muted-note attestation-share-hint">${escapeHtml(t("attestationShareHint"))}</p>
      <button id="btnCopyAttestationHash" class="btn btn-primary btn-sm" type="button" style="margin-top:12px;width:100%;" data-copy-attestation-hash="1">${escapeHtml(t("btnCopyProofHash"))}</button>
    `;
  }

  function openAttestationModal() {
    const chip = document.getElementById("ppFingerprintChip");
    if (chip && chip.classList) {
      chip.classList.remove("is-scanning");
      void chip.offsetWidth;
      chip.classList.add("is-scanning");
      clearTimeout(chip._scanTimer);
      chip._scanTimer = setTimeout(() => chip.classList.remove("is-scanning"), 450);
    }
    try {
      if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
        navigator.vibrate(25);
      }
    } catch (_) {}
    renderAttestationModal();
    const modal = document.getElementById("attestationModal");
    if (modal && modal.classList) modal.classList.remove("hidden");
  }

  function renderGoldPartnerCard(p, tierInfo) {
    const card = document.getElementById("goldPartnerCard");
    if (!card) return;
    const unlocked = Boolean(state.authenticated && p && p.username && tierInfo && tierInfo.isGoldPartner);
    card.classList.toggle("hidden", !unlocked);
    if (!unlocked) return;
    const markup = buildGoldPartnerBadgeMarkup(p.username);
    const preview = document.getElementById("goldBadgePreview");
    const codeBox = document.getElementById("goldBadgeEmbedCode");
    if (preview) preview.innerHTML = markup;
    if (codeBox) codeBox.textContent = markup;
  }

  function renderScoreActions(details) {
    const domainPoints = document.getElementById("scoreDomainPoints");
    const nodePoints = document.getElementById("scoreNodePoints");
    const label = document.getElementById("scoreDomainStatus");
    const nodeStatus = document.getElementById("scoreNodeStatus");
    const action = document.getElementById("btnScoreDomain");
    if (!domainPoints || !nodePoints || !label || !action) return;
    const credited = Number(details?.domainBonus) > 0;
    const expired = Boolean(details?.domainNeedsReverification);
    const nodeCredited = Number(details?.nodeBonus) > 0;
    domainPoints.textContent = `+${numberText(details?.domainBonusAvailable || 5)}`;
    domainPoints.classList.toggle("pill-net", credited);
    nodePoints.textContent = `+${numberText(details?.nodeBonusAvailable || 5)}`;
    nodePoints.classList.toggle("pill-net", nodeCredited);
    nodePoints.classList.toggle("pill-warn", !nodeCredited);
    if (nodeStatus) nodeStatus.textContent = t(nodeCredited ? "scoreNodeVerified" : "scoreNodePending");
    label.textContent = t(credited ? "scoreDomainCredited" : expired ? "scoreDomainExpired" : "scoreDomainOffer");
    action.textContent = t(credited || expired ? "manageApp" : "linkApp");
  }

  async function refreshMyPassport() {
    if (!state.sessionToken || !state.authenticated) return;
    const token = state.sessionToken;
    const passport = state.passport;
    try {
      const res = await fetch("/api/v1/me/passport", { headers: { Authorization: `Bearer ${token}` } });
      const data = await res.json();
      if (state.sessionToken !== token || state.passport !== passport || !res.ok || !data.passport) return;
      state.passport = data.passport;
      renderPassport();
    } catch (_) {}
  }

  function renderPassport() {
    const p = state.passport;
    const isAuth = Boolean(state.authenticated && p && p.username);
    const cardEl = document.getElementById("passportCard");
    const connectBtn = document.getElementById("btnConnectPi");
    const badgeEl = document.getElementById("ppBadge");
    const attSubEl = document.getElementById("ppAttestationSub");
    const boundRowEl = document.getElementById("ppBoundWalletRow");
    const boundValEl = document.getElementById("ppBoundWalletVal");
    const verifyBtn = document.getElementById("btnVerifyPi");
    const copyBtn = document.getElementById("btnCopyVerifyLink");
    const qrBox = document.getElementById("ppQrContainer");
    const qrWrap = qrBox ? qrBox.closest(".qr-wrap") : null;
    const qrCap = document.getElementById("ppQrCaption");
    const listEl = document.getElementById("ppCredList");
    renderScoreDetails(isAuth ? p.trustScoreDetails : null);
    renderScoreActions(isAuth ? p.trustScoreDetails : null);

    if (cardEl && cardEl.classList) {
      cardEl.classList.remove("tier-blue", "tier-silver", "tier-gold");
    }

    if (!isAuth) {
      cancelScoreUnlockAnimation();
      const isConnecting = Boolean(state.authenticatingPi);
      document.getElementById("ppUsername").textContent = t("guestUsername");
      document.getElementById("ppPassportId").textContent = "PP-XXXX-PI";
      document.getElementById("ppScore").textContent = `— / ${numberText(100)}`;
      document.getElementById("ppScoreBar").style.width = "0%";
      badgeEl.className = "status-chip guest";
      badgeEl.textContent = t("guestBadge");
      if (attSubEl && attSubEl.classList) attSubEl.classList.add("hidden");
      if (boundRowEl && boundRowEl.classList) boundRowEl.classList.add("hidden");
      if (boundValEl) boundValEl.textContent = "";
      verifyBtn.className = "btn btn-primary";
      if (isConnecting) {
        setButtonBusy(verifyBtn, true, t("authConnecting"));
      } else {
        setButtonBusy(verifyBtn, false, t("guestSignInBtn"));
      }
      renderGoldPartnerCard(null, null);
      if (connectBtn) {
        connectBtn.classList.add("btn-connect-glow");
        connectBtn.classList.remove("is-connected");
        if (isConnecting) {
          setButtonBusy(connectBtn, true, t("authConnecting"));
        } else {
          setButtonBusy(connectBtn, false, t("connectPi"));
        }
      }
      const myAppsSignIn = document.getElementById("btnMyAppsSignIn");
      if (myAppsSignIn) {
        if (isConnecting) setButtonBusy(myAppsSignIn, true, t("authConnecting"));
        else setButtonBusy(myAppsSignIn, false, t("myAppsSignIn"));
      }
      if (copyBtn) copyBtn.classList.add("btn-dimmed");
      if (qrWrap) {
        qrWrap.classList.add("qr-locked");
        qrWrap.classList.toggle("is-auth-loading", isConnecting);
      }
      if (qrCap) qrCap.textContent = t(isConnecting ? "authVerifyingIdentity" : "qrLockedCaption");
      if (qrBox) {
        qrBox.innerHTML = `<div class="qr-locked-box"><svg class="qr-lock-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg></div>`;
      }
      document.getElementById("ppCredCount").textContent = numberText(0);
      if (listEl) listEl.innerHTML = `<p class="muted-note">${escapeHtml(t("noCredsGuest"))}</p>`;
      const apiPreview = document.getElementById("apiEndpointPreview");
      if (apiPreview) apiPreview.textContent = "GET /api/v1/verify/Pepe08087";
      return;
    }

    if (qrWrap) qrWrap.classList.remove("is-auth-loading");
    if (connectBtn) {
      connectBtn.disabled = false;
      connectBtn.removeAttribute?.("aria-busy");
      connectBtn.classList.remove("is-busy");
    }

    document.getElementById("ppUsername").textContent = `@${p.username}`;
    document.getElementById("ppPassportId").textContent = p.passportId || "PP-0000-PI";
    const resolvedScore = Math.max(0, Math.min(100, Math.round(Number(p.trustScore || 0))));
    const scoreAnimActive = Boolean(state.scoreUnlockAnim && state.scoreUnlockAnim.active && state.scoreUnlockAnim.targetScore === resolvedScore);
    if (!scoreAnimActive) {
      cancelScoreUnlockAnimation();
      document.getElementById("ppScore").textContent = `${numberText(resolvedScore)} / ${numberText(100)}`;
    }
    document.getElementById("ppScoreBar").style.width = `${Math.min(100, Math.max(5, resolvedScore))}%`;

    const tierInfo = computeClientReputationTier(p);
    if (cardEl && cardEl.classList && tierInfo.cardClass) {
      cardEl.classList.add(tierInfo.cardClass);
    }
    if (attSubEl) {
      attSubEl.textContent = t("verifiedAttestationSub");
      if (attSubEl.classList) attSubEl.classList.toggle("hidden", !p.verified);
    }
    const walletMaskedStr = (p.wallet_bound || p.walletBound)
      ? String(p.wallet_masked || p.walletMasked || "").trim()
      : "";
    if (boundRowEl && boundRowEl.classList) {
      boundRowEl.classList.toggle("hidden", !walletMaskedStr);
    }
    if (boundValEl) {
      boundValEl.textContent = walletMaskedStr ? `${walletMaskedStr} ✓` : "";
    }
    renderGoldPartnerCard(p, tierInfo);

    const hasPending = Boolean(state.pendingVerificationPayment && state.pendingVerificationPayment.paymentId && state.pendingVerificationPayment.txid);
    if (hasPending) {
      badgeEl.className = "status-chip unverified";
      badgeEl.textContent = t("pendingVerificationBadge");
      verifyBtn.className = "btn btn-primary";
      verifyBtn.textContent = t("btnResumeVerification");
    } else if (p.verified) {
      applyRankBadgeElement(badgeEl, tierInfo.badgeClass || "tier-blue", tierInfo.badgeText || t("tierBluePioneer"), tierInfo.tier || "blue");
      verifyBtn.className = "btn btn-verified-pill";
      verifyBtn.textContent = t("passportAlreadyVerifiedBtn");
    } else {
      // 35 / 100 Unverified: no rank badge under @username
      badgeEl.className = "status-chip hidden";
      badgeEl.textContent = "";
      verifyBtn.className = "btn btn-primary";
      verifyBtn.textContent = t("btnVerifyPi");
    }
    syncVerifyButtonState();

    if (connectBtn) {
      connectBtn.textContent = `✓ ${t("connectedAs")}`;
      connectBtn.classList.remove("btn-connect-glow");
      connectBtn.classList.add("is-connected");
    }
    if (copyBtn) copyBtn.classList.remove("btn-dimmed");
    if (qrWrap) qrWrap.classList.remove("qr-locked");
    if (qrCap) qrCap.textContent = p.passportId || t("qrCaption");
    if (window.ProofPassQR && qrBox) {
      qrBox.innerHTML = window.ProofPassQR.renderSvg(getVerifyUrl(p.username), 104);
    }

    const creds = (Array.isArray(p.credentials) ? [...p.credentials] : []).sort((a, b) => {
      const ta = Date.parse(a?.issued_at || a?.issuedAt || "") || 0;
      const tb = Date.parse(b?.issued_at || b?.issuedAt || "") || 0;
      return tb - ta;
    });
    document.getElementById("ppCredCount").textContent = numberText(creds.length);
    if (!creds.length) {
      listEl.innerHTML = `<p class="muted-note">${escapeHtml(t("noCredentials"))}</p>`;
    } else {
      listEl.innerHTML = creds.map((c) => {
        const hasValidId = /^[A-Za-z0-9_-]{1,120}$/.test(c.id || "") && ["identity_verify", "credential_stamp"].includes(c.type) && /^[a-f0-9]{64}$/i.test(c.txid || "") && c.amount_pi > 0;
        const isDomainCert = c.type === "credential_stamp" && Boolean(c.domain);
        const credDisplayHost = isDomainCert ? resolveCredentialDisplayHost(c) : "";
        const issuedRaw = c.issued_at || c.issuedAt || "";
        const scoreBadge = isDomainCert && c.trust_score !== null && c.trust_score !== undefined
          ? `<span class="pill ${Number(c.trust_score) >= 75 ? "pill-net" : "pill-warn"} ltr-num">${numberText(Number(c.trust_score))} / ${numberText(100)}</span>`
          : "";
        return `
        <div class="cred-item">
          <div class="cred-top">
            <span>✓ ${escapeHtml(credentialTitle(c))}</span>
            <span class="pill pill-net">${escapeHtml(formatCredentialAmount(c))}</span>
          </div>
          ${issuedRaw ? `<div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("credentialDate"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(formatLocalDateTime(issuedRaw))}</span></div>` : ""}
          ${isDomainCert ? `<div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("credentialDomainLabel"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(credDisplayHost)}</span></div>` : ""}
          ${scoreBadge ? `<div class="kv-row" style="padding:5px 0;"><span class="kv-key">${escapeHtml(t("credentialScoreLabel"))}</span><span class="kv-val">${scoreBadge}</span></div>` : ""}
          <div class="metric-label" style="margin-top:6px;">${escapeHtml(t("proofHashLabel"))}</div>
          <div class="mono">${escapeHtml((c.proof_hash || "").slice(0, 32))}...</div>
          ${(hasValidId || isDomainCert) ? `
            <div class="compact-actions">
              ${hasValidId ? `<a class="btn btn-glass btn-sm" href="${escapeHtml(credentialLink(c.id))}" data-open-credential="${escapeHtml(c.id)}">${escapeHtml(t("credentialOpen"))}</a>` : ""}
              ${hasValidId ? `<button class="btn btn-glass btn-sm" type="button" data-copy-credential="${escapeHtml(c.id)}">${escapeHtml(t("credentialCopy"))}</button>` : ""}
              ${isDomainCert ? `<button class="btn btn-refresh-free btn-sm" type="button" data-refresh-cert-domain="${escapeHtml(c.domain)}" data-refresh-cert-id="${escapeHtml(c.id)}">${escapeHtml(t("btnFreeScoreRefresh"))}</button>` : ""}
            </div>` : ""}
        </div>`;
      }).join("");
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
      return false;
    }
    if (state.authenticatingPi) return false;
    state.authAttemptSeq += 1;
    state.authenticatingPi = true;
    syncVerifyButtonState();
    // Instant 0ms visual feedback: spinner on login button + cyan-teal shimmer on locked padlock box
    if (!state.authenticated) {
      renderPassport();
    } else {
      const connectBtn = document.getElementById("btnConnectPi");
      if (connectBtn) setButtonBusy(connectBtn, true, t("authConnecting"));
    }

    try {
      const auth = await window.Pi.authenticate(["username", "payments"], onIncompletePaymentFound);
      if (!auth || !auth.accessToken) {
        state.piSdkAuthed = false;
        state.authenticated = false;
        state.sessionToken = null;
        state.authenticatingPi = false;
        resetPrivateAppState();
        renderPassport();
        showToast(t("toastAuthRequired"), 3800);
        return false;
      }
      state.piSdkAuthed = true;
      const res = await fetch("/api/auth/pi", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ accessToken: auth.accessToken }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok || !data.passport || !data.sessionToken) {
        resetSessionPaymentState();
        clearBrowserSession();
        state.piSdkAuthed = false;
        state.authenticated = false;
        state.sessionToken = null;
        state.piUid = null;
        state.authenticatingPi = false;
        resetPrivateAppState();
        renderPassport();
        showToast(t(backendErrorKey(res.status, "toastAuthRequired", data)), 4000);
        return false;
      }
      const pendingSdkPayment = state.pendingIncompletePayment;
      state.authenticatingPi = false;
      const mySeq = applyAuthenticatedSession(data);
      triggerPassportUnlockFeedback();
      await restorePendingPaymentsAfterLogin();
      if (mySeq !== state.sessionSeq) return false;
      if (pendingSdkPayment) {
        state.pendingIncompletePayment = pendingSdkPayment;
        await resumePendingPayment();
      }
      return true;
    } catch (_) {
      state.piSdkAuthed = false;
      state.authenticated = false;
      state.sessionToken = null;
      state.authenticatingPi = false;
      resetPrivateAppState();
      renderPassport();
      showToast(t("toastAuthRequired"), 3800);
      return false;
    } finally {
      state.authenticatingPi = false;
      syncVerifyButtonState();
      if (!state.authenticated) renderPassport();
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

  async function refreshDomainCertificateScore(domain, credentialId = null, button = null) {
    if (!state.authenticated || !state.sessionToken) {
      showToast(t("toastAuthRequired"), 3400);
      return { ok: false };
    }
    const cleanDomain = normalizeDomainClient(domain);
    if (!cleanDomain && !credentialId) return { ok: false };
    setButtonBusy(button, true, t("btnFreeScoreRefresh"));
    showToast(t("toastScoreRefreshBusy"), 2400);
    try {
      const res = await fetch("/api/v1/credentials/refresh-score", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.sessionToken}`,
        },
        body: JSON.stringify({ domain: cleanDomain || undefined, credentialId: credentialId || undefined }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showToast(t(backendErrorKey(res.status, "toastError", data)), 3800);
        return { ok: false, status: res.status, data };
      }
      if (data.credential && state.passport && Array.isArray(state.passport.credentials)) {
        const idx = state.passport.credentials.findIndex((c) => c.id === data.credential.id);
        if (idx >= 0) state.passport.credentials[idx] = data.credential;
        else state.passport.credentials.unshift(data.credential);
      }
      if (state.verifyResult?.mode === "app" && data.audit) {
        const currentAliases = new Set(collectAppDomainAliases([
          state.verifyResult.data?.domain,
          state.verifyResult.data?.url,
          state.verifyResult.data?.canonical_domain,
          state.verifyResult.data?.canonicalDomain,
          state.verifyResult.data?.pinet_domain,
          state.verifyResult.data?.linkedDomain,
        ]));
        if (currentAliases.has(cleanDomain) || (data.credential?.domain && currentAliases.has(normalizeDomainClient(data.credential.domain)))) {
          const refreshedAudit = { ...data.audit, userCertificate: data.credential || state.verifyResult.data?.userCertificate || null };
          state.verifyResult = { mode: "app", data: { ok: true, ...refreshedAudit, audit: refreshedAudit } };
          renderVerifyResult();
        }
      }
      if (state.publicCredential?.credential && data.credential && state.publicCredential.credential.id === data.credential.id) {
        state.publicCredential = { credential: { ...state.publicCredential.credential, ...data.credential } };
        renderPublicCredential();
      }
      renderPassport();
      renderMyApps();
      showToast(String(t("toastScoreRefreshed")).replace("{score}", numberText(data.trustScore ?? 0)), 3600);
      return { ok: true, data };
    } catch (_) {
      showToast(t("apiConnectionError"), 3600);
      return { ok: false };
    } finally {
      setButtonBusy(button, false, t("btnFreeScoreRefresh"));
    }
  }

  async function startVerificationPayment(options = {}) {
    if (!state.piReady || typeof window.Pi === "undefined") {
      showToast(t("toastPreviewMode"), 3800);
      return;
    }
    if (state.completingPayment && state.activePaymentSeq === state.sessionSeq) return;

    if (!state.piSdkAuthed) {
      const authed = await authenticatePi();
      if (!authed || !state.authenticated || !state.sessionToken || !state.piSdkAuthed) {
        return;
      }
      if (state.pendingVerificationPayment && state.pendingVerificationPayment.paymentId && state.pendingVerificationPayment.txid) {
        return;
      }
      if (state.completingPayment && state.activePaymentSeq === state.sessionSeq) {
        return;
      }
    }

    const mySeq = state.sessionSeq;
    const myToken = state.sessionToken;
    const myUsername = state.passport && state.passport.username;
    const myVerified = Boolean(state.passport && state.passport.verified);
    const requestedType = options && options.type
      ? options.type
      : (myVerified ? "credential_stamp" : "identity_verify");
    const targetDomain = options && options.domain ? normalizeDomainClient(options.domain) : null;
    const targetScore = options && Number.isFinite(Number(options.trustScore)) ? Number(options.trustScore) : null;

    // Duplicate Stamp Prevention preflight before creating any Pi payment
    const needsPreflight = requestedType === "identity_verify" || (requestedType === "credential_stamp" && Boolean(targetDomain));
    if (needsPreflight) {
      try {
        const preRes = await fetch("/api/payments/check", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${myToken}`,
          },
          body: JSON.stringify({ type: requestedType, domain: targetDomain || undefined }),
        });
        if (mySeq !== state.sessionSeq) return;
        const preData = await preRes.json().catch(() => null);
        if (preData && preData.already_verified) {
          if (preData.passport) {
            state.passport = preData.passport;
            renderPassport();
          }
          if (requestedType === "identity_verify") {
            showToast(t("passportAlreadyVerifiedToast"), 3600);
          } else {
            showToast(t("domainAlreadyCertifiedToast"), 3600);
            if (preData.credential?.id) void openPublicCredential(preData.credential.id);
          }
          return { ok: false, already_verified: true, credential: preData.credential || null };
        }
      } catch (_) {}
    }

    state.completingPayment = true;
    state.activePaymentSeq = mySeq;
    syncVerifyButtonState();

    const releaseIfCurrent = () => {
      if (mySeq !== state.sessionSeq) return;
      state.completingPayment = false;
      state.activePaymentSeq = null;
      syncVerifyButtonState();
    };

    const metadata = {
      type: requestedType,
      username: myUsername,
    };
    if (targetDomain) metadata.domain = targetDomain;
    if (targetScore !== null) metadata.trustScore = targetScore;

    try {
      window.Pi.createPayment(
        {
          amount: (window.PROOFPASS_NET ? window.PROOFPASS_NET.feeAmount : 0.1),
          memo: requestedType === "credential_stamp"
            ? (targetDomain ? `ProofPass Ecosystem Certificate (${targetDomain})` : `ProofPass Credential Stamp (@${myUsername})`)
            : `ProofPass Identity Verification (@${myUsername})`,
          metadata,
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
              showToast(t(backendErrorKey(approveRes.status, "toastError", errData)), 4000);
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
    if (!input) return;
    const modes = {
      pioneer: "placeholderPioneer",
      chain: "placeholderChain",
      app: "placeholderApp",
      asset: "placeholderAsset",
      node: "nodeKeyLabel",
    };
    const isNode = state.verifyMode === "node";
    const isAsset = state.verifyMode === "asset";
    input.placeholder = t(modes[state.verifyMode] || "placeholderPioneer");
    input.dir = isNode ? "ltr" : "auto";
    const chainRow = document.getElementById("chainSwitchRow");
    if (chainRow && chainRow.classList) {
      if (state.verifyMode === "chain" || isAsset) chainRow.classList.remove("hidden");
      else chainRow.classList.add("hidden");
    }
    document.getElementById("nodeVerifyHelp")?.classList.toggle("hidden", !isNode);
    const button = document.getElementById("btnRunVerify");
    if (button) button.textContent = t(isNode ? "nodeSubmitForm" : "btnSearch");
  }

  function setVerifyMode(mode) {
    state.verifyMode = mode;
    document.querySelectorAll(".mode-pills .mode-btn").forEach((button) => {
      button.classList.toggle("active", button.getAttribute("data-mode") === mode);
    });
    const nodeAux = document.getElementById("btnVerifyNodeMode");
    if (nodeAux && nodeAux.classList) {
      nodeAux.classList.toggle("active", mode === "node");
    }
    updateVerifyPlaceholder();
  }

  function syncVerifyClearButton() {
    const input = document.getElementById("verifyInput");
    const clearBtn = document.getElementById("btnClearVerifyInput");
    if (!clearBtn) return;
    const hasVal = Boolean(input && String(input.value || "").length > 0);
    clearBtn.classList?.toggle("hidden", !hasVal);
  }

  function clearVerifyInput() {
    const input = document.getElementById("verifyInput");
    if (input) {
      input.value = "";
      if (typeof input.focus === "function") input.focus();
    }
    syncVerifyClearButton();
  }

  function openNodeLookup() {
    switchTab("verify");
    setVerifyMode("node");
    state.verifyRequest += 1;
    state.publicCredential = null;
    state.verifyResult = null;
    document.getElementById("verifyInput").value = "";
    syncVerifyClearButton();
    document.getElementById("verifyResultArea").innerHTML = "";
  }

  function setActiveChain(nextChain) {
    const normalized = nextChain === "stellar" ? "stellar" : "pi";
    state.chain = normalized;
    document.querySelectorAll("#chainSwitchRow .mode-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-chain") === normalized);
    });
  }

  async function trySmartAssetFallback(q, request) {
    const activePiNet = getCurrentNetKey();
    try {
      const piRes = await fetch(`/api/verify/asset?q=${encodeURIComponent(q)}&network=${encodeURIComponent(activePiNet)}`);
      const piData = await piRes.json();
      if (request !== state.verifyRequest) return { stale: true };
      if (piRes.ok && piData && piData.ok && piData.found && piData.primary) {
        return { matched: true, chain: "pi", data: { ...piData, _autoSwitchedToAsset: true } };
      }
    } catch (_) {}

    if (request !== state.verifyRequest) return { stale: true };

    try {
      const stRes = await fetch(`/api/verify/asset?q=${encodeURIComponent(q)}&network=stellar`);
      const stData = await stRes.json();
      if (request !== state.verifyRequest) return { stale: true };
      if (
        stRes.ok &&
        stData &&
        stData.ok &&
        stData.found &&
        stData.primary &&
        Number(stData.primary.holders_count || 0) >= 1000
      ) {
        return { matched: true, chain: "stellar", data: { ...stData, _autoSwitchedToAsset: true } };
      }
    } catch (_) {}

    if (request !== state.verifyRequest) return { stale: true };
    return { matched: false };
  }

  function isReservedNativePiQuery(raw) {
    const s = String(raw || "").trim().toLowerCase().replace(/\s+/g, " ");
    return s === "pi" || s === "picoin" || s === "pi coin" || s === "π";
  }

  async function runVerifyLookup(overrideQuery, lookupOpts = {}) {
    const skipNetworkFallback = Boolean(lookupOpts && lookupOpts.skipNetworkFallback);
    const input = document.getElementById("verifyInput");
    const q = String(overrideQuery !== undefined ? overrideQuery : input.value).trim();
    if (!q) return;
    state.publicCredential = null;
    if (overrideQuery !== undefined) {
      input.value = q;
      syncVerifyClearButton();
    }

    // Native PI Protection: intercept reserved PI / PICOIN / PI COIN / π from ANY Verify tile
    // BEFORE Horizon /assets or Stellar fallback so PI never resolves to a fake Stellar clone!
    if (isReservedNativePiQuery(q)) {
      state.verifyRequest += 1;
      setVerifyMode("asset");
      setActiveChain("pi");
      input.value = q;
      syncVerifyClearButton();
      state.verifyResult = {
        mode: "asset",
        data: {
          ok: true,
          kind: "native_pi",
          found: true,
          network: getCurrentNetKey(),
        },
      };
      renderVerifyResult();
      return;
    }

    const originMode = state.verifyMode;
    const isHex64 = /^[a-fA-F0-9]{64}$/.test(q);
    const looksLikeAssetPair = /^[A-Za-z0-9]{1,12}:G[A-Z2-7]{55}$/i.test(q);
    const looksLikeUrl = !looksLikeAssetPair && (/^https?:\/\//i.test(q) || /^[a-z0-9.-]+\.[a-z]{2,}([/?#].*)?$/i.test(q));
    const looksLikeWallet = /^G[A-Z2-7]{55}$/i.test(q);
    const looksLikePassportId = /^PP-[A-Z0-9-]+-PI$/i.test(q);
    const looksLikeExplicitAtUser = /^@[a-zA-Z0-9_-]{3,32}$/.test(q);
    const looksLikePlainUsername =
      !isHex64 &&
      !looksLikeAssetPair &&
      !looksLikeUrl &&
      !looksLikeWallet &&
      !q.includes(":") &&
      !/\s/.test(q) &&
      /^[A-Za-z0-9_]{3,32}$/.test(q);
    const looksLikeTokenSymbol =
      !isHex64 &&
      !looksLikeAssetPair &&
      !looksLikeUrl &&
      !looksLikeWallet &&
      !q.startsWith("@") &&
      !/\s/.test(q) &&
      /^[A-Za-z0-9]{2,12}$/.test(q);
    const looksLikePioneerUsername =
      !isHex64 &&
      !looksLikeAssetPair &&
      !looksLikeUrl &&
      !looksLikeWallet &&
      !/^localhost(?::\d+)?(?:\/|$)/i.test(q) &&
      /^@?[a-zA-Z0-9_-]{3,32}$/.test(q);
    const verifyRunBtn = document.getElementById("btnRunVerify");
    const restoreVerifyBtn = (reqId) => {
      if (reqId === state.verifyRequest) {
        setButtonBusy(verifyRunBtn, false, t(state.verifyMode === "node" ? "nodeSubmitForm" : "btnSearch"));
      }
    };

    if (isHex64) {
      const request = ++state.verifyRequest;
      const activeMode = state.verifyMode;
      setButtonBusy(verifyRunBtn, true, t("loading"));
      state.verifyResult = { message: "loading" };
      renderVerifyResult();
      try {
        const hashRes = await fetch(`/api/v1/verify/hash/${encodeURIComponent(q)}`);
        const hashData = await hashRes.json();
        if (request !== state.verifyRequest) return;
        if (hashRes.ok && hashData.ok && hashData.found && hashData.authentic) {
          state.verifyResult = { mode: "hash", data: hashData };
          renderVerifyResult();
          return;
        }
        // Smart 64-char fallback: if not a ProofPass proof_hash, try live Horizon txid lookup
        // (directly on Tx / Wallet tile, or auto-switching from Pioneer tile when a live tx matches)
        if (activeMode === "chain" || activeMode === "pioneer") {
          try {
            const chainRes = await fetch(`/api/v1/blockchain/lookup?q=${encodeURIComponent(q)}&chain=${encodeURIComponent(state.chain)}`);
            const chainData = await chainRes.json();
            if (request !== state.verifyRequest) return;
            if (chainRes.ok && chainData.ok) {
              if (activeMode !== "chain") {
                setVerifyMode("chain");
                input.value = q;
                syncVerifyClearButton();
                showToast(t("autoSwitchChain"), 2600);
              }
              state.verifyResult = { mode: "chain", data: chainData };
              renderVerifyResult();
              return;
            }
            if (activeMode === "chain" && chainData && (chainData.errorCode === "horizon_timeout" || chainData.errorCode === "horizon_unavailable")) {
              state.verifyResult = { message: backendErrorKey(chainRes.status, "horizonUnavailableError", chainData) };
              renderVerifyResult();
              return;
            }
          } catch (_) {
            if (activeMode === "chain") throw _;
          }
        }
        state.verifyResult = {
          mode: "hash",
          data: hashData && typeof hashData === "object"
            ? { ...hashData, ok: true, found: false, authentic: false, proofHash: q.toLowerCase() }
            : { ok: true, found: false, authentic: false, proofHash: q.toLowerCase() },
        };
      } catch (_) {
        if (request !== state.verifyRequest) return;
        state.verifyResult = { message: "apiConnectionError" };
      } finally {
        restoreVerifyBtn(request);
      }
      renderVerifyResult();
      return;
    }

    let autoSwitchedToAssetNow = false;
    let pendingPioneerSwitch = false;
    let lookupMode = originMode;
    if (looksLikeAssetPair && originMode !== "asset") {
      setVerifyMode("asset");
      lookupMode = "asset";
      input.value = q;
      syncVerifyClearButton();
      autoSwitchedToAssetNow = true;
    } else if (looksLikeUrl && originMode !== "app") {
      setVerifyMode("app");
      lookupMode = "app";
      input.value = q;
      showToast(t("autoSwitchApp"), 2600);
    } else if (looksLikeWallet && originMode !== "chain" && originMode !== "node") {
      setVerifyMode("chain");
      lookupMode = "chain";
      input.value = q;
      showToast(t("autoSwitchChain"), 2600);
    } else if (originMode === "asset" && (looksLikeExplicitAtUser || looksLikePassportId)) {
      setVerifyMode("pioneer");
      lookupMode = "pioneer";
      input.value = q;
      syncVerifyClearButton();
    } else if (looksLikePioneerUsername && originMode !== "pioneer" && originMode !== "asset") {
      if (looksLikeTokenSymbol) {
        // Keep current tile active while probing Pioneer -> Asset so Pioneer tile never flashes on token inputs
        lookupMode = "pioneer";
        pendingPioneerSwitch = true;
      } else {
        setVerifyMode("pioneer");
        lookupMode = "pioneer";
        input.value = q;
        showToast(t("autoSwitchPioneer"), 2600);
      }
    }
    const request = ++state.verifyRequest;
    const mode = lookupMode;
    setButtonBusy(verifyRunBtn, true, t("loading"));
    state.verifyResult = { message: "loading" };
    renderVerifyResult();

    // 2-char token symbols (e.g. "OP") are too short for Pi usernames (min 3 chars): check asset fallback directly from Pioneer/Chain/App/Node tiles
    if (looksLikeTokenSymbol && q.length < 3 && originMode !== "asset") {
      try {
        const fb2 = await trySmartAssetFallback(q, request);
        if (fb2.stale || request !== state.verifyRequest) return;
        if (fb2.matched) {
          setVerifyMode("asset");
          setActiveChain(fb2.chain);
          input.value = q;
          syncVerifyClearButton();
          state.verifyResult = { mode: "asset", data: fb2.data };
          restoreVerifyBtn(request);
          renderVerifyResult();
          return;
        }
      } catch (_) {}
    }

    const assetNetwork = state.chain === "stellar" ? "stellar" : getCurrentNetKey();
    const routes = {
      pioneer: `/api/v1/verify/${encodeURIComponent(q.replace(/^@+/, ""))}`,
      chain: `/api/v1/blockchain/lookup?q=${encodeURIComponent(q)}&chain=${encodeURIComponent(state.chain)}`,
      app: "/api/v1/audit-app",
      asset: `/api/verify/asset?q=${encodeURIComponent(q)}&network=${encodeURIComponent(assetNetwork)}`,
      node: `/api/v1/nodes/lookup?key=${encodeURIComponent(q)}`,
    };
    const appHeaders = { "Content-Type": "application/json" };
    if (mode === "app" && state.authenticated && state.sessionToken) {
      appHeaders.Authorization = `Bearer ${state.sessionToken}`;
    }
    const options = mode === "app" ? {
      method: "POST", headers: appHeaders, body: JSON.stringify({ url: q }),
    } : undefined;
    try {
      const res = await fetch(routes[mode], options);
      const data = await res.json();
      if (request !== state.verifyRequest) return;

      // Smart token-symbol fallback when Pioneer is not registered (from Pioneer, Wallet, App, or Node tile)
      const isUnregisteredPioneer =
        mode === "pioneer" &&
        data &&
        data.ok &&
        (data.found === false || data.registered === false);
      if (isUnregisteredPioneer && looksLikeTokenSymbol && originMode !== "asset") {
        const fb = await trySmartAssetFallback(q, request);
        if (fb.stale || request !== state.verifyRequest) return;
        if (fb.matched) {
          setVerifyMode("asset");
          setActiveChain(fb.chain);
          input.value = q;
          syncVerifyClearButton();
          state.verifyResult = { mode: "asset", data: fb.data };
          renderVerifyResult();
          return;
        }
      }

      // Unified Stellar auto-fallback when scanning directly inside the Token / Asset tile on Pi network (0 Pi results -> Stellar holders >= 1000)
      if (
        mode === "asset" &&
        state.chain === "pi" &&
        !skipNetworkFallback &&
        !looksLikeAssetPair &&
        res.ok &&
        data &&
        data.ok &&
        !data.found
      ) {
        try {
          const stRes = await fetch(`/api/verify/asset?q=${encodeURIComponent(q)}&network=stellar`);
          const stData = await stRes.json();
          if (request !== state.verifyRequest) return;
          if (
            stRes.ok &&
            stData &&
            stData.ok &&
            stData.found &&
            stData.primary &&
            Number(stData.primary.holders_count || 0) >= 1000
          ) {
            setActiveChain("stellar");
            state.verifyResult = { mode: "asset", data: { ...stData, _autoSwitchedToAsset: true } };
            renderVerifyResult();
            return;
          }
        } catch (_) {}
      }

      // Reverse Stellar -> Pi asset fallback when scanning on Stellar inside Token / Asset tile and getting 0 results
      if (
        mode === "asset" &&
        state.chain === "stellar" &&
        !skipNetworkFallback &&
        !looksLikeAssetPair &&
        res.ok &&
        data &&
        data.ok &&
        !data.found
      ) {
        try {
          const piNet = getCurrentNetKey();
          const piRes = await fetch(`/api/verify/asset?q=${encodeURIComponent(q)}&network=${encodeURIComponent(piNet)}`);
          const piData = await piRes.json();
          if (request !== state.verifyRequest) return;
          if (piRes.ok && piData && piData.ok && piData.found && piData.primary) {
            setActiveChain("pi");
            state.verifyResult = { mode: "asset", data: { ...piData, _autoSwitchedToAsset: true } };
            renderVerifyResult();
            return;
          }
        } catch (_) {}
      }

      // Reverse Asset -> Registered Pioneer fallback when 0 matching tokens exist on both networks
      const noTokenMatched =
        mode === "asset" &&
        ((res.ok && data && data.ok && !data.found) ||
          (res.status === 400 && data && data.errorCode === "invalid_asset_query"));
      if (noTokenMatched && looksLikePlainUsername) {
        try {
          const pioRes = await fetch(`/api/v1/verify/${encodeURIComponent(q)}`);
          const pioData = await pioRes.json();
          if (request !== state.verifyRequest) return;
          if (pioRes.ok && pioData && pioData.ok && pioData.found !== false && pioData.registered !== false) {
            setVerifyMode("pioneer");
            input.value = q;
            syncVerifyClearButton();
            state.verifyResult = { mode: "pioneer", data: pioData };
            renderVerifyResult();
            return;
          }
        } catch (_) {}
      }

      if (pendingPioneerSwitch) {
        setVerifyMode("pioneer");
        input.value = q;
        showToast(t("autoSwitchPioneer"), 2600);
      }

      if (!data.ok && !(mode === "node" && data.status === "invalid_key")) {
        const fallback = mode === "app" ? "domainScanError"
          : mode === "asset" && res.status === 400 ? "invalidAssetQuery"
          : mode === "chain" && res.status === 400 ? "invalidChainLookup"
          : res.status === 404 ? "backendNotFound" : "toastError";
        state.verifyResult = { message: backendErrorKey(res.status, fallback, data) };
      } else {
        const finalData = (mode === "asset" && autoSwitchedToAssetNow && data && typeof data === "object")
          ? { ...data, _autoSwitchedToAsset: true }
          : data;
        state.verifyResult = { mode, data: finalData };
      }
    } catch (_) {
      if (request !== state.verifyRequest) return;
      state.verifyResult = { message: "apiConnectionError" };
    } finally {
      restoreVerifyBtn(request);
    }
    renderVerifyResult();
    if (mode === "app" && state.authenticated && state.sessionToken && state.myApps === null) {
      void loadMyApps();
    }
  }

  function renderHashVerifyResult(data, area) {
    if (!data || !data.found || !data.authentic) {
      area.innerHTML = `
        <div class="glass-card hash-verify-invalid">
          <div class="eco-head" style="margin-bottom:8px;">
            <span class="hash-title-invalid">${escapeHtml(t("hashUnrecognizedTitle"))}</span>
          </div>
          <p class="muted-note" style="color:#fecdd3;margin-bottom:10px;">${escapeHtml(t("hashUnrecognizedDesc"))}</p>
          ${data?.proofHash ? `<div class="metric-label">${escapeHtml(t("proofHashLabel"))}</div><div class="mono" dir="ltr">${escapeHtml(data.proofHash)}</div>` : ""}
        </div>
      `;
      return;
    }

    const tierInfo = computeClientReputationTier({
      verified: true,
      trustScore: data.passportTrustScore ?? data.trustScore,
      reputationTier: data.reputationTier,
      verifiedAppsCount: data.verifiedAppsCount,
    });
    const badgeHtml = tierInfo.badgeText
      ? `<span class="status-chip ${escapeHtml(tierInfo.badgeClass || "tier-blue")}">${getTierEmblemSvg(tierInfo.tier || "blue")}<span>${escapeHtml(tierInfo.badgeText)}</span></span>`
      : "";
    const recordTypeLabel = data.type === "credential_stamp"
      ? t("credentialStampTitle")
      : t("credentialIdentityTitle");

    area.innerHTML = `
      <div class="glass-card hash-verify-authentic">
        <div class="eco-head" style="margin-bottom:10px;flex-wrap:wrap;">
          <span class="hash-title-authentic">${escapeHtml(t("hashAuthenticTitle"))}</span>
          <span class="pill pill-net ltr-num">${numberText(Number(data.trustScore || 0))} / ${numberText(100)}</span>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
          <div style="font-size:1.05rem;font-weight:800;direction:ltr;">@${escapeHtml(data.username)}</div>
          ${badgeHtml}
        </div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("hashTypeLabel"))}</span><span class="kv-val">${escapeHtml(recordTypeLabel)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("passportIdLabel"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(data.passportId)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("trustScoreLabel"))}</span><span class="kv-val ltr-num">${numberText(Number(data.trustScore || 0))} / ${numberText(100)}</span></div>
        ${data.domain ? `<div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("credentialDomainLabel"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(data.domain)}</span></div>` : ""}
        <div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("credentialDate"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(formatLocalDateTime(data.issuedAt))}</span></div>
        <div class="metric-label" style="margin-top:8px;">${escapeHtml(t("proofHashLabel"))}</div>
        <div class="mono" dir="ltr">${escapeHtml(data.proofHash)}</div>
      </div>
    `;
  }

  function renderVerifyResult() {
    const { mode, message, data } = state.verifyResult;
    const area = document.getElementById("verifyResultArea");
    if (message) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t(message))}</p></div>`;
      return;
    }
    const renderers = {
      pioneer: renderPioneerLookupResult,
      chain: renderChainLookupResult,
      app: renderAppAuditResult,
      asset: renderAssetLookupResult,
      node: renderNodeLookup,
      hash: renderHashVerifyResult,
    };
    renderers[mode](data, area);
  }

  const assetIntFormatter = new Intl.NumberFormat("en", { maximumFractionDigits: 0, useGrouping: true });
  const assetSupplyFormatter = new Intl.NumberFormat("en", { maximumFractionDigits: 4, useGrouping: true });

  function formatAssetNumber(val, isInteger = false) {
    const n = Number(val);
    if (!Number.isFinite(n)) return "0";
    return isInteger ? assetIntFormatter.format(Math.round(n)) : assetSupplyFormatter.format(n);
  }

  function renderNativePiProtectionCard(area) {
    area.innerHTML = `
      <div class="glass-card chain-result-card native-pi-card">
        <div class="eco-head chain-card-head">
          <h3 class="section-title" style="margin:0;">${escapeHtml(t("nativePiCardHeader"))}</h3>
          <span class="pill pill-net native-pi-net-pill" dir="ltr">✓ Pi Mainnet</span>
        </div>
        <div class="native-pi-hero">
          <div class="native-pi-emblem" aria-hidden="true">π</div>
          <div class="native-pi-hero-text">
            <span class="native-pi-code mono" dir="ltr">PI</span>
            <span class="native-pi-pill">${escapeHtml(t("nativePiNotTokenPill"))}</span>
          </div>
        </div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("assetIssuerLabel"))}</span><span class="kv-val">${escapeHtml(t("nativePiIssuerVal"))}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("nativePiVerifyLabel"))}</span><span class="kv-val native-pi-verify-val">${escapeHtml(t("nativePiVerifyVal"))}</span></div>
        <div class="native-pi-iou-box" role="alert">
          <div class="native-pi-iou-title">⚠️ ${escapeHtml(t("nativePiIouTitle"))}</div>
          <p class="native-pi-iou-body">${escapeHtml(t("nativePiIouBody"))}</p>
        </div>
        <a href="https://minepi.com/kyb-list/" target="_blank" rel="noopener noreferrer" class="btn btn-kyb-outline chain-explorer-btn">${escapeHtml(t("btnPiKybList"))}</a>
      </div>
    `;
  }

  function renderAssetLookupResult(data, area) {
    if (!data || !data.ok) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("toastError"))}</p></div>`;
      return;
    }
    if (data.kind === "native_pi") {
      renderNativePiProtectionCard(area);
      return;
    }
    const assets = Array.isArray(data.assets) ? data.assets : [];
    const primary = data.primary || assets[0] || null;
    if (!data.found || !primary) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("assetNotFound"))}</p></div>`;
      return;
    }

    const flags = primary.flags || {};
    const flagPills = [];
    if (flags.auth_clawback_enabled) {
      flagPills.push(`<span class="asset-flag-pill flag-warn">⚠ ${escapeHtml(t("assetFlagClawback"))}</span>`);
    }
    if (flags.auth_revocable) {
      flagPills.push(`<span class="asset-flag-pill flag-warn">${escapeHtml(t("assetFlagRevocable"))}</span>`);
    }
    if (flags.auth_immutable) {
      flagPills.push(`<span class="asset-flag-pill flag-ok">${escapeHtml(t("assetFlagImmutable"))}</span>`);
    }
    if (!flagPills.length) {
      flagPills.push(`<span class="asset-flag-pill flag-neutral">${escapeHtml(t("assetFlagStandard"))}</span>`);
    }

    const isMulti = Boolean(data.multiple_issuers || data.issuer_count_capped || assets.length > 1);
    const issuerCount = Number(data.issuer_count || assets.length || 1);
    const isCapped = Boolean(data.issuer_count_capped || primary.issuer_count_capped);
    const issuerCountDisplay = isCapped ? `${numberText(Math.max(200, issuerCount))}+` : numberText(issuerCount);
    const multiWarnHtml = isMulti
      ? `<div class="asset-multi-warn" role="alert">⚠ ${escapeHtml(String(t("assetMultiIssuerWarn")).replace("{n}", issuerCountDisplay))}</div>`
      : "";

    const issuerPp = primary.issuer_passport || null;
    const isIssuerVerified = Boolean(issuerPp && issuerPp.verified && issuerPp.username && issuerPp.passport_id);
    const issuerBannerHtml = isIssuerVerified
      ? `<div class="wallet-crypto-bound-banner asset-issuer-verified-banner">
          <div class="wallet-crypto-bound-title">${escapeHtml(
            String(t("assetIssuerVerified"))
              .replace("{username}", issuerPp.username)
              .replace("{passportId}", issuerPp.passport_id)
          )}</div>
          ${Number.isFinite(Number(issuerPp.trust_score)) ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("trustScoreLabel"))}</span><span class="kv-val ltr-num" dir="ltr">${numberText(Number(issuerPp.trust_score))} / ${numberText(100)}</span></div>` : ""}
          ${issuerPp.primary_app_host ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("credentialDomainLabel"))}</span><span class="kv-val mono chain-domain-val" dir="ltr">${escapeHtml(issuerPp.primary_app_host)}</span></div>` : ""}
        </div>`
      : `<div class="asset-issuer-unverified-box">
          <span class="asset-unverified-pill">${escapeHtml(t("assetIssuerUnverified"))}</span>
        </div>`;

    const issuerMasked = primary.issuer_masked || truncateMiddle(primary.asset_issuer, 4, 4);
    const isStellarAsset = String(data.network || data.networkLabel || "").toLowerCase().includes("stellar");
    const explorerBtnLabel = t(isStellarAsset ? "btnOpenStellarExplorer" : "btnOpenExplorer");
    const explorerBtn = primary.explorer_url
      ? `<a href="${escapeHtml(primary.explorer_url)}" target="_blank" rel="noopener noreferrer" class="btn btn-glass chain-explorer-btn">${escapeHtml(explorerBtnLabel)}</a>`
      : "";

    const otherIssuersHtml = assets.length > 1
      ? `<div class="asset-other-issuers">
          <div class="asset-other-title">${escapeHtml(t("assetOtherIssuersTitle"))}</div>
          ${assets.slice(1, 5).map((alt) => `
            <div class="kv-row asset-alt-row">
              <span class="kv-key mono" dir="ltr">${escapeHtml(alt.issuer_masked || truncateMiddle(alt.asset_issuer, 4, 4))}</span>
              <span class="kv-val ltr-num" dir="ltr">${escapeHtml(formatAssetNumber(alt.holders_count, true))}</span>
            </div>
          `).join("")}
        </div>`
      : "";

    const autoSwitchNoteHtml = data._autoSwitchedToAsset
      ? `<div class="asset-autoswitch-note" role="status">↻ ${escapeHtml(t("assetAutoSwitchedNote"))}</div>`
      : "";
    const isPiImpersonation = /^(?:PI|PICOIN)$/i.test(String(primary.asset_code || "").trim()) && Boolean(primary.asset_issuer);
    const impersonationAlertHtml = isPiImpersonation
      ? `<div class="asset-impersonation-alert" role="alert">${escapeHtml(t("assetPiImpersonationAlert"))}</div>`
      : "";

    area.innerHTML = `
      <div class="glass-card chain-result-card asset-trust-card${isPiImpersonation ? " asset-impersonation-card" : ""}">
        <div class="eco-head chain-card-head">
          <h3 class="section-title" style="margin:0;">${escapeHtml(t("assetProfileTitle"))}</h3>
          <span class="pill pill-net">${escapeHtml(networkName(data.network || data.networkLabel))}</span>
        </div>
        ${impersonationAlertHtml}
        ${autoSwitchNoteHtml}
        <div class="asset-code-header">
          <span class="asset-code-badge mono" dir="ltr">${escapeHtml(primary.asset_code)}</span>
          <span class="asset-issuer-chip mono" dir="ltr">${escapeHtml(issuerMasked)}</span>
        </div>
        ${multiWarnHtml}
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("assetIssuerLabel"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(issuerMasked)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("assetHoldersLabel"))}</span><span class="kv-val ltr-num" dir="ltr">${escapeHtml(formatAssetNumber(primary.holders_count, true))}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("assetSupplyLabel"))}</span><span class="kv-val ltr-num mono" dir="ltr">${escapeHtml(formatAssetNumber(primary.total_supply, false))}</span></div>
        ${primary.home_domain ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("assetHomeDomainLabel"))}</span><span class="kv-val mono chain-domain-val" dir="ltr">${escapeHtml(primary.home_domain)}</span></div>` : ""}
        <div class="asset-flags-block">
          <div class="asset-flags-label">${escapeHtml(t("assetFlagsLabel"))}</div>
          <div class="asset-flags-row">${flagPills.join("")}</div>
        </div>
        ${issuerBannerHtml}
        ${otherIssuersHtml}
        ${explorerBtn}
      </div>
    `;
  }

  function renderNodeLookup(data, area) {
    if (data.status === "invalid_key") {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("nodeKeyInvalid"))}</p></div>`;
      return;
    }
    const statuses = { listed: "nodeRankingListed", not_listed: "nodeRankingNotListed", ranking_unavailable: "nodeRankingUnavailable" };
    const row = (label, value) => `<div class="kv-row"><span class="kv-key">${escapeHtml(t(label))}</span><bdi class="kv-val">${escapeHtml(value)}</bdi></div>`;
    const points = t("nodePendingPoints").replace("{n}", numberText(data.nodeBonusAvailable || 5));
    area.innerHTML = `
      <div class="glass-card">
        <h3 class="section-title">${escapeHtml(t(statuses[data.status] || "nodeRankingUnavailable"))}</h3>
        <p class="mono" dir="ltr">${escapeHtml(data.publicKey)}</p>
        ${data.status === "listed" ? `${row("nodeRankingRank", numberText(data.rank))}<div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("nodeRankingActive"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(formatLocalDateTime(data.lastActiveAt))}</span></div>` : ""}
        <p class="muted-note">${escapeHtml(t("nodeRankingHint"))}</p>
        <div class="compact-actions"><a href="${escapeHtml(data.explorerUrl)}" class="btn btn-glass btn-sm" target="_blank" rel="noopener noreferrer">${escapeHtml(t("nodeRankingLink"))}</a></div>
      </div>
      <div class="glass-card">
        <div class="eco-head"><strong>${escapeHtml(t("scoreNodePending"))}</strong><bdi class="pill pill-warn">${escapeHtml(points)}</bdi></div>
      </div>`;
  }

  function renderPioneerLookupResult(data, area) {
    if (!data || !data.ok) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("toastError"))}</p></div>`;
      return;
    }
    if (data.found === false || data.registered === false) {
      const msg = t("unregisteredMsg");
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

    const lookupTier = computeClientReputationTier(data);
    const badgeHtml = data.verified
      ? `<span class="status-chip ${escapeHtml(lookupTier.badgeClass || "tier-blue")}">${getTierEmblemSvg(lookupTier.tier || "blue")}<span>${escapeHtml(lookupTier.badgeText || t("tierBluePioneer"))}</span></span>`
      : "";
    const explorerBtn = data.explorerUrl
      ? `<a href="${escapeHtml(data.explorerUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-glass" style="margin-top:10px;text-decoration:none;">${escapeHtml(t("btnOpenExplorer"))}</a>`
      : "";
    const boundWalletMasked = (data.wallet_bound || data.walletBound)
      ? String(data.wallet_masked || data.walletMasked || "").trim()
      : "";
    const boundWalletRowHtml = boundWalletMasked
      ? `<div class="kv-row bound-wallet-kv-row"><span class="kv-key">${escapeHtml(t("lblBoundWallet"))}</span><span class="kv-val mono bound-wallet-chip" dir="ltr">${escapeHtml(boundWalletMasked)} ✓</span></div>`
      : "";

    area.innerHTML = `
      <div class="glass-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
          <div style="font-size:1.1rem;font-weight:800;direction:ltr;">@${escapeHtml(data.username)}</div>
          ${badgeHtml}
        </div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("passportIdLabel"))}</span><span class="kv-val mono">${escapeHtml(data.passportId)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("trustScoreLabel"))}</span><span class="kv-val ltr-num">${numberText(data.trustScore)} / ${numberText(100)}</span></div>
        ${boundWalletRowHtml}
        ${data.attestation && data.attestation.signed === false ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("attestationLabel"))}</span><span class="kv-val"><span class="status-chip guest">${escapeHtml(t("attestationUnsigned"))}</span></span></div>` : ""}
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

  function truncateMiddle(value, head = 10, tail = 6) {
    const s = String(value || "").trim();
    if (!s) return "—";
    if (s.length <= head + tail + 2) return s;
    return `${s.slice(0, head)}…${s.slice(-tail)}`;
  }

  function formatWalletAgeLabel(days) {
    if (days === null || days === undefined || !Number.isFinite(Number(days))) return "";
    const d = Math.max(0, Math.floor(Number(days)));
    if (d < 1) return t("walletAgeToday");
    if (d < 45) return String(t("walletAgeDays")).replace("{n}", numberText(d));
    if (d < 365) return String(t("walletAgeMonths")).replace("{n}", numberText(Math.max(1, Math.floor(d / 30))));
    return String(t("walletAgeYears")).replace("{n}", numberText(Math.max(1, Math.floor(d / 365))));
  }

  function renderChainLookupResult(data, area) {
    if (!data || !data.ok) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("toastError"))}</p></div>`;
      return;
    }

    const isTx = data.kind === "transaction" || data.type === "transaction";
    const explorerBtn = data.explorerUrl
      ? `<a href="${escapeHtml(data.explorerUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-glass chain-explorer-btn">${escapeHtml(t("btnOpenExplorer"))}</a>`
      : "";

    if (isTx) {
      const ppMatch = data.proofpassMatch || data.proofpass_match || null;
      const hasPpMatch = Boolean(ppMatch && ppMatch.matched);
      const matchTarget = hasPpMatch
        ? (ppMatch.displayDomain || ppMatch.pinetDomain || ppMatch.domain || ppMatch.passportId || "")
        : "";
      const ppMatchHtml = hasPpMatch
        ? `<div class="chain-pp-match-box">
            <span class="pill pill-net chain-pp-match-pill">${escapeHtml(t("txProofPassMatchBadge"))}</span>
            ${ppMatch.passportId ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("passportIdLabel"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(ppMatch.passportId)}</span></div>` : ""}
            ${(ppMatch.displayDomain || ppMatch.pinetDomain || ppMatch.domain) ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("credentialDomainLabel"))}</span><span class="kv-val mono chain-domain-val" dir="ltr">${escapeHtml(ppMatch.displayDomain || ppMatch.pinetDomain || ppMatch.domain)}</span></div>` : ""}
          </div>`
        : "";
      const cleanMemo = String(data.memo || "").trim();
      const tsStr = data.createdAt ? formatLocalDateTime(data.createdAt) : "—";
      const srcTrunc = data.sourceAccount ? truncateMiddle(data.sourceAccount, 10, 6) : "—";
      const hashTrunc = data.hash ? truncateMiddle(data.hash, 14, 6) : "—";
      const txAuth = data.asset_authenticity || data.assetAuthenticity || null;
      const txAsset = data.asset_summary || data.assetSummary || null;
      let txShieldHtml = "";
      if (txAuth === "native_pi_mainnet") {
        txShieldHtml = `<div class="tx-shield-banner tx-shield-native">${escapeHtml(t("txShieldNativePi"))}</div>`;
      } else if (txAuth === "testnet_pi") {
        txShieldHtml = `<div class="tx-shield-banner tx-shield-testnet" role="alert">${escapeHtml(t("txShieldTestnetPi"))}</div>`;
      } else if (txAuth === "impersonation_token") {
        const fakeIssuerMasked = txAsset?.issuer_masked || (txAsset?.asset_issuer ? truncateMiddle(txAsset.asset_issuer, 4, 4) : "");
        txShieldHtml = `<div class="tx-shield-banner tx-shield-impersonation" role="alert">
          <div>${escapeHtml(t("txShieldImpersonation"))}</div>
          ${fakeIssuerMasked ? `<div class="tx-shield-sub mono" dir="ltr">${escapeHtml(txAsset?.asset_code || "PI")}:${escapeHtml(fakeIssuerMasked)}</div>` : ""}
        </div>`;
      } else if (txAuth === "custom_token" && txAsset && txAsset.asset_code) {
        const tokIssuerMasked = txAsset.issuer_masked || (txAsset.asset_issuer ? truncateMiddle(txAsset.asset_issuer, 4, 4) : "");
        txShieldHtml = `<div class="tx-shield-banner tx-shield-custom">
          <span>${escapeHtml(t("txShieldCustomTokenLabel"))}:</span>
          <span class="mono" dir="ltr">${escapeHtml(txAsset.asset_code)}${tokIssuerMasked ? ` (${escapeHtml(tokIssuerMasked)})` : ""}</span>
        </div>`;
      }

      area.innerHTML = `
        <div class="glass-card chain-result-card">
          <div class="eco-head chain-card-head">
            <h3 class="section-title" style="margin:0;">${escapeHtml(t("blockchainProofTitle"))}</h3>
            <span class="pill pill-net">${escapeHtml(networkName(data.network))}</span>
          </div>
          ${txShieldHtml}
          ${ppMatchHtml}
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("statusLabel"))}</span><span class="kv-val">${escapeHtml(t(data.successful ? "statusSuccess" : "chainFailed"))}</span></div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("ledgerLabel"))}</span><span class="kv-val mono ltr-num" dir="ltr">${data.ledger ? `#${escapeHtml(String(data.ledger))}` : "—"}</span></div>
          ${data.createdAt ? `<div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("txTimestampLabel"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(tsStr)}</span></div>` : ""}
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("txHashLabel"))}</span><span class="kv-val mono chain-hash-val" dir="ltr">${escapeHtml(hashTrunc)}</span></div>
          ${data.sourceAccount ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("txSourceAccountLabel"))}</span><span class="kv-val mono chain-hash-val" dir="ltr">${escapeHtml(srcTrunc)}</span></div>` : ""}
          ${cleanMemo ? `<div class="kv-row chain-memo-row"><span class="kv-key">${escapeHtml(t("txMemoLabel"))}</span><span class="kv-val mono chain-memo-val" dir="auto">${escapeHtml(cleanMemo)}</span></div>` : ""}
          ${explorerBtn}
        </div>
      `;
      return;
    }

    // Wallet Trust Profile (56-char G... account)
    const accountId = data.accountId || data.id || "";
    const isActive = data.activeOnChain !== undefined ? Boolean(data.activeOnChain) : (data.activationStatus !== "inactive");
    const ppLink = data.proofpassLink || data.proofpass_link || null;
    const binding = data.passport_binding || data.passportBinding || (ppLink && ppLink.passport_binding) || null;
    const isCryptoBound = Boolean(binding && binding.bound && binding.username && binding.passport_id);
    const isLinked = Boolean(isCryptoBound || (ppLink && ppLink.linked));
    const trustSummary = data.trustSummary || (
      !isActive ? "inactive" : (isLinked ? "verified_active" : "new_or_unlinked")
    );
    const trustSummaryMap = {
      verified_active: { cls: "wallet-trust-verified", key: "walletTrustVerifiedActive", icon: "✓" },
      active_on_chain: { cls: "wallet-trust-active", key: "walletTrustActiveOnChain", icon: "●" },
      new_or_unlinked: { cls: "wallet-trust-caution", key: "walletTrustNewOrUnlinked", icon: "⚠" },
      inactive: { cls: "wallet-trust-caution", key: "walletTrustInactive", icon: "⚠" },
    };
    const trustMeta = trustSummaryMap[trustSummary] || trustSummaryMap.new_or_unlinked;

    const ageStr = formatWalletAgeLabel(data.walletAgeDays);
    const firstActivityHtml = data.firstActivityDate
      ? `<span class="kv-val ltr-num"><bdi class="mono" dir="ltr">${escapeHtml(data.firstActivityDate)}</bdi>${ageStr ? ` · <bdi>${escapeHtml(ageStr)}</bdi>` : ""}</span>`
      : `<span class="kv-val">—</span>`;

    const hasRecentCount = data.recentTxCount !== null && data.recentTxCount !== undefined && Number.isFinite(Number(data.recentTxCount));
    const recentCountNum = hasRecentCount ? `${numberText(Number(data.recentTxCount))}${data.recentTxCapped ? "+" : ""}` : null;
    const recentActivityStr = hasRecentCount
      ? String(t("walletRecentTxCount")).replace("{n}", recentCountNum)
      : "—";

    let ppBadgeHtml = "";
    if (isCryptoBound) {
      const boundBannerText = String(t("walletBoundBanner"))
        .replace("{username}", binding.username)
        .replace("{passportId}", binding.passport_id);
      const boundScoreNum = binding.trust_score !== undefined && binding.trust_score !== null && Number.isFinite(Number(binding.trust_score))
        ? Number(binding.trust_score)
        : null;
      const boundLedgerNum = binding.ledger ? String(binding.ledger) : null;
      const linkedDomain = ppLink ? (ppLink.displayDomain || ppLink.pinetDomain || ppLink.domain || "") : "";
      ppBadgeHtml = `<div class="wallet-crypto-bound-banner">
          <div class="wallet-crypto-bound-title">${escapeHtml(boundBannerText)}</div>
          ${boundScoreNum !== null ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("trustScoreLabel"))}</span><span class="kv-val ltr-num" dir="ltr">${numberText(boundScoreNum)} / ${numberText(100)}</span></div>` : ""}
          ${boundLedgerNum ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("ledgerLabel"))}</span><span class="kv-val mono ltr-num" dir="ltr">#${escapeHtml(boundLedgerNum)}</span></div>` : ""}
          ${linkedDomain ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("credentialDomainLabel"))}</span><span class="kv-val mono chain-domain-val" dir="ltr">${escapeHtml(linkedDomain)}</span></div>` : ""}
        </div>`;
    } else if (isLinked && ppLink) {
      ppBadgeHtml = `<div class="chain-pp-match-box">
          <span class="pill pill-net chain-pp-match-pill">✓ ${escapeHtml(t("walletLinkedVerified"))}</span>
          ${ppLink.passportId ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("passportIdLabel"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(ppLink.passportId)}</span></div>` : ""}
          ${(ppLink.displayDomain || ppLink.pinetDomain || ppLink.domain) ? `<div class="kv-row chain-pp-subrow"><span class="kv-key">${escapeHtml(t("credentialDomainLabel"))}</span><span class="kv-val mono chain-domain-val" dir="ltr">${escapeHtml(ppLink.displayDomain || ppLink.pinetDomain || ppLink.domain)}</span></div>` : ""}
        </div>`;
    } else {
      ppBadgeHtml = `<div class="kv-row"><span class="kv-key">${escapeHtml(t("walletProofPassLabel"))}</span><span class="kv-val wallet-unlinked-val">${escapeHtml(t("walletNotBoundNote"))}</span></div>`;
    }

    area.innerHTML = `
      <div class="glass-card chain-result-card">
        <div class="eco-head chain-card-head">
          <h3 class="section-title" style="margin:0;">${escapeHtml(t("walletProfileTitle"))}</h3>
          ${data.network ? `<span class="pill pill-net">${escapeHtml(networkName(data.network))}</span>` : ""}
        </div>
        <div class="wallet-trust-banner ${escapeHtml(trustMeta.cls)}">
          <span aria-hidden="true">${trustMeta.icon}</span>
          <span>${escapeHtml(t(trustMeta.key))}</span>
        </div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("chainAccount"))}</span><span class="kv-val mono chain-hash-val" dir="ltr">${escapeHtml(truncateMiddle(accountId, 10, 6))}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("walletActivationLabel"))}</span><span class="kv-val"><span class="pill ${isActive ? "pill-net" : "pill-warn"}">${escapeHtml(t(isActive ? "walletActiveOnChain" : "walletNotFoundInactive"))}</span></span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("walletFirstActivityLabel"))}</span>${firstActivityHtml}</div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("walletRecentTxLabel"))}</span><span class="kv-val ltr-num">${escapeHtml(recentActivityStr)}</span></div>
        ${isActive && data.lastModifiedLedger ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("ledgerLabel"))}</span><span class="kv-val mono ltr-num" dir="ltr">#${escapeHtml(String(data.lastModifiedLedger))}</span></div>` : ""}
        ${ppBadgeHtml}
        ${explorerBtn}
      </div>
    `;
  }

  function renderPhishingReasonList(reasons) {
    const list = Array.isArray(reasons) ? reasons : [];
    if (!list.length) return "";
    const items = list.map((code) => {
      const key = `phishingReason_${code}`;
      const label = t(key);
      return `<li class="phishing-reason-item"><span class="audit-mark-fail" aria-hidden="true">✕</span><span>${escapeHtml(label)}</span></li>`;
    }).join("");
    return `
      <div class="phishing-reasons-heading">${escapeHtml(t("phishingReasonsTitle"))}</div>
      <ul class="phishing-reason-list">${items}</ul>
    `;
  }

  function renderAppAuditResult(data, area) {
    const a = data && (data.audit || (data.appName ? data : null));
    if (!data || !data.ok || !a) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t("toastError"))}</p></div>`;
      return;
    }
    const score = Number(a.trustScore || 0);
    const domainLabel = a.domain || normalizeDomainClient(a.url || data.url || "");
    const phishingRisk = a.phishingRisk || "none";
    const phishingReasons = Array.isArray(a.phishingReasons) ? a.phishingReasons : [];

    if (phishingRisk === "high") {
      area.innerHTML = `
        <div class="glass-card phishing-card-high">
          <div class="eco-head" style="margin-bottom:6px;flex-wrap:wrap;">
            <span class="phishing-title-high">⚠ ${escapeHtml(t("phishingHighTitle"))}</span>
            <span class="pill pill-danger ltr-num">${numberText(0)} / ${numberText(100)}</span>
          </div>
          <div class="phishing-banner-high">${escapeHtml(t("phishingHighBanner"))}</div>
          <div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(domainLabel)}</span></div>
          ${renderPhishingReasonList(phishingReasons)}
          <button class="btn btn-danger-share btn-sm" type="button" style="width:100%;" data-share-phishing-domain="${escapeHtml(domainLabel)}">${escapeHtml(t("btnSharePhishingWarning"))}</button>
        </div>
      `;
      return;
    }

    const mark = (ok) => (ok
      ? `<span class="audit-mark-ok">✓</span>`
      : `<span class="audit-mark-fail">✕</span>`);

    if (phishingRisk === "suspicious") {
      area.innerHTML = `
        <div class="glass-card phishing-card-suspicious">
          <div class="eco-head" style="margin-bottom:6px;flex-wrap:wrap;">
            <span class="phishing-title-suspicious">⚠ ${escapeHtml(t("phishingSuspiciousTitle"))}</span>
            <span class="pill pill-warn ltr-num">${numberText(score)} / ${numberText(100)}</span>
          </div>
          <div class="phishing-banner-suspicious">${escapeHtml(t("phishingSuspiciousBanner"))}</div>
          <div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(domainLabel)}</span></div>
          ${renderPhishingReasonList(phishingReasons)}
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(a.httpsOk)}</span></div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkValidation"))}</span><span class="kv-val">${mark(a.validationKeyOk)}</span></div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkPiSdk"))}</span><span class="kv-val">${mark(a.piSdkOk)}</span></div>
          <button class="btn btn-glass btn-sm" type="button" style="width:100%;margin-top:10px;" data-share-phishing-domain="${escapeHtml(domainLabel)}">${escapeHtml(t("btnSharePhishingWarning"))}</button>
        </div>
      `;
      return;
    }

    const isOfficialPiCore = Boolean(a.official_pi_domain || data.official_pi_domain || a.officialPiDomain);
    if (isOfficialPiCore) {
      area.innerHTML = `
        <div class="glass-card official-pi-card">
          <div class="eco-head" style="margin-bottom:8px;flex-wrap:wrap;">
            <span class="pill pill-net official-pi-badge">✓ ${escapeHtml(t("officialPiDomainBadge"))}</span>
            <span class="pill pill-net ltr-num">${numberText(100)} / ${numberText(100)}</span>
          </div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("auditAppName"))}</span><span class="kv-val">${escapeHtml(formatDisplayAppName(a.domain || a.url || data.url, a.appName))}</span></div>
          <div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(domainLabel)}</span></div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(a.httpsOk !== false)}</span></div>
          <div class="official-pi-note">✓ ${escapeHtml(t("officialPiDomainNote"))}</div>
        </div>
      `;
      return;
    }

    const isOfficialPiInsecureHttp = Boolean(
      a.official_pi_insecure_http || data.official_pi_insecure_http || a.officialPiInsecureHttp
    );
    if (isOfficialPiInsecureHttp) {
      const secureHttpsUrl = String(
        a.secure_url || data.secure_url || a.secureUrl || (domainLabel ? `https://${domainLabel}` : "")
      ).trim();
      area.innerHTML = `
        <div class="glass-card official-pi-insecure-card">
          <div class="eco-head" style="margin-bottom:8px;flex-wrap:wrap;">
            <span class="pill pill-warn official-pi-insecure-badge">⚠ ${escapeHtml(t("officialPiInsecureBadge"))}</span>
            <span class="pill pill-warn ltr-num">${numberText(score)} / ${numberText(100)}</span>
          </div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("auditAppName"))}</span><span class="kv-val">${escapeHtml(formatDisplayAppName(a.domain || a.url || data.url, a.appName))}</span></div>
          <div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(domainLabel)}</span></div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(false)}</span></div>
          <div class="official-pi-insecure-note">⚠ ${escapeHtml(t("officialPiInsecureHttpNote"))}</div>
          ${secureHttpsUrl ? `<button class="btn btn-primary btn-sm official-pi-rescan-btn" type="button" data-rescan-secure-url="${escapeHtml(secureHttpsUrl)}">${escapeHtml(t("btnScanSecureHttps"))}</button>` : ""}
        </div>
      `;
      return;
    }

    const kybStatus = a.kyb_status || data.kyb_status || null;
    const kybListUrl = a.kyb_list_url || data.kyb_list_url || "https://minepi.com/kyb-list/";
    if (kybStatus === "verified" || kybStatus === "unlisted_exchange") {
      const isKybVerified = kybStatus === "verified";
      const kybCardClass = isKybVerified ? "kyb-exchange-card kyb-exchange-verified" : "kyb-exchange-card kyb-exchange-unlisted";
      const kybStatusPill = isKybVerified
        ? `<span class="pill pill-net kyb-status-pill">${escapeHtml(t("kybPillVerified"))}</span>`
        : `<span class="pill pill-warn kyb-status-pill">${escapeHtml(t("kybPillUnlisted"))}</span>`;
      const kybRowValHtml = isKybVerified
        ? `<span class="kyb-check-val-ok">${escapeHtml(t("kybRowListedVal"))}</span>`
        : `<span class="kyb-check-val-warn">${escapeHtml(t("kybRowNotListedVal"))}</span>`;
      const kybFooterBoxHtml = isKybVerified
        ? `<div class="kyb-verified-box">
            <div class="kyb-verified-title">${escapeHtml(t("kybVerifiedBadge"))}</div>
            <a href="${escapeHtml(kybListUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-kyb-outline btn-sm kyb-link-btn">${escapeHtml(t("btnPiKybList"))}</a>
          </div>`
        : `<div class="kyb-unlisted-box" role="alert">
            <p class="kyb-unlisted-text">${escapeHtml(t("kybUnlistedAdvisory"))}</p>
            <a href="${escapeHtml(kybListUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-kyb-outline btn-sm kyb-link-btn">${escapeHtml(t("btnPiKybList"))}</a>
          </div>`;
      area.innerHTML = `
        <div class="glass-card ${kybCardClass}">
          <div class="eco-head kyb-exchange-head">
            <h3 class="section-title" style="margin:0;">${escapeHtml(t("exchangeAuditTitle"))}</h3>
            ${kybStatusPill}
          </div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("exchangeNameLabel"))}</span><span class="kv-val">${escapeHtml(formatDisplayAppName(a.domain || a.url || data.url, a.appName))}</span></div>
          <div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(domainLabel)}</span></div>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(a.httpsOk)}</span></div>
          <div class="kv-row kyb-check-row"><span class="kv-key">${escapeHtml(t("checkOfficialKyb"))}</span><span class="kv-val">${kybRowValHtml}</span></div>
          ${kybFooterBoxHtml}
        </div>
      `;
      return;
    }

    const isPinetLimited = Boolean(
      a.pinetWrapperLimited || (a.pinetHint && !a.linkedDomain && score < 85)
    );
    const pillHtml = isPinetLimited
      ? `<span class="pill pill-warn">${escapeHtml(t("pinetLimitedPill"))}</span>`
      : `<span class="${score >= 75 ? "pill pill-net ltr-num" : "pill pill-warn ltr-num"}">${numberText(score)} / ${numberText(100)}</span>`;
    const pinetCheckVal = (ok) => (ok
      ? `<span class="audit-mark-ok">✓</span>`
      : (isPinetLimited
        ? `<span class="audit-mark-pinet">${escapeHtml(t("pinetHiddenLabel"))}</span>`
        : `<span class="audit-mark-fail">✕</span>`));
    const linkedOriginHtml = a.linkedDomain
      ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("auditLinkedOrigin"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(a.linkedDomain)}</span></div>`
      : "";
    const linkedOwnerHtml = a.linkedOwner
      ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("auditLinkedOwner"))}</span><span class="kv-val mono" dir="ltr">@${escapeHtml(String(a.linkedOwner).replace(/^@+/, ""))}</span></div>`
      : "";
    const pinetLookalikeOfficial = isPinetLimited
      ? String(a.pinet_lookalike_official || data.pinet_lookalike_official || a.pinetLookalikeOfficial || "").trim().toLowerCase()
      : "";
    const pinetTitleMissing = Boolean(
      isPinetLimited && (a.pinet_title_missing || data.pinet_title_missing || a.pinetTitleMissing)
    );
    const pinetLookalikeTextHtml = pinetLookalikeOfficial
      ? escapeHtml(String(t("pinetLookalikeWarning"))).replace(
        "{official}",
        `<bdi class="mono" dir="ltr">${escapeHtml(pinetLookalikeOfficial)}</bdi>`
      )
      : "";
    const pinetLookalikeHtml = pinetLookalikeOfficial
      ? `<div class="pinet-lookalike-box">
          <p class="pinet-lookalike-text">⚠ ${pinetLookalikeTextHtml}</p>
          <button class="btn btn-primary btn-sm pinet-lookalike-rescan-btn" type="button" data-rescan-official-url="${escapeHtml(`https://${pinetLookalikeOfficial}`)}">${escapeHtml(t("btnScanOfficialDomain"))}</button>
        </div>`
      : "";
    const pinetTitleMissingHtml = pinetTitleMissing
      ? `<div class="pinet-title-missing-note">ℹ ${escapeHtml(t("pinetTitleMissingNote"))}</div>`
      : "";
    const pinetNoticeHtml = isPinetLimited
      ? `<div class="pinet-hint-box" style="margin-top:12px;">⚠ ${escapeHtml(t("pinetVisitorHintMsg"))}</div>`
      : (a.pinetSelfDeclared
        ? `<div class="pinet-declared-note">ℹ ${escapeHtml(t("pinetSelfDeclaredNote"))}</div>`
        : "");
    const scannedDomain = normalizeDomainClient(a.domain || a.url || data.url || "");
    const canonicalDomain = normalizeDomainClient(a.canonical_domain || data.canonical_domain || a.canonicalDomain || a.linkedDomain || "");
    const pinetAliasDomain = normalizeDomainClient(a.pinet_domain || data.pinet_domain || a.pinetDomain || "");
    const aliasCandidates = [scannedDomain, canonicalDomain, pinetAliasDomain, a.linkedDomain].filter(Boolean);
    const serverUserCert = a.userCertificate || data.userCertificate || null;
    if (serverUserCert && state.authenticated && state.passport && Array.isArray(state.passport.credentials)) {
      if (!state.passport.credentials.some((c) => c.id === serverUserCert.id)) {
        state.passport.credentials.unshift(serverUserCert);
      }
    }
    const existingCert = serverUserCert || (aliasCandidates.length ? findUserDomainCertificate(aliasCandidates) : null);
    const targetDomain = normalizeDomainClient(existingCert?.domain || canonicalDomain || scannedDomain);
    const hasPiAppSignals = Boolean(a.validationKeyOk || a.piSdkOk || a.registryVerified || a.linkedDomain || existingCert);
    const externalSiteNoteHtml = !isPinetLimited && !hasPiAppSignals
      ? `<div class="external-site-note">ℹ ${escapeHtml(t("externalSiteNotPiAppNote"))}</div>`
      : "";
    const isVerifiedOwner = Boolean(state.authenticated && aliasCandidates.length && userHasVerifiedOwnershipOfApp(aliasCandidates));
    const prefillVerifyUrl = String(a.scannedUrl || a.url || data.url || (targetDomain ? `https://${targetDomain}` : "")).trim();
    const certActionHtml = targetDomain && !isPinetLimited && hasPiAppSignals
      ? (state.authenticated && existingCert
        ? `<div class="cert-action-row">
            <a class="btn btn-verified-pill btn-sm" href="${escapeHtml(credentialLink(existingCert.id))}" data-open-credential="${escapeHtml(existingCert.id)}">${escapeHtml(t("appAlreadyCertifiedBtn"))}</a>
            <button class="btn btn-refresh-free btn-sm" type="button" data-refresh-cert-domain="${escapeHtml(targetDomain)}" data-refresh-cert-id="${escapeHtml(existingCert.id)}">${escapeHtml(t("btnFreeScoreRefresh"))}</button>
          </div>`
        : (isVerifiedOwner
          ? `<div class="cert-action-row">
              <button class="btn btn-primary btn-sm" type="button" data-stamp-domain="${escapeHtml(targetDomain)}" data-stamp-score="${escapeHtml(String(score))}">${escapeHtml(t("btnStampAppCert"))}</button>
            </div>`
          : `<div class="owner-stamp-gate-note">
              <p class="owner-stamp-gate-text">${escapeHtml(t("verifyOwnerToStampNote"))}</p>
              <button class="btn btn-glass btn-sm owner-stamp-gate-btn" type="button" data-verify-ownership-url="${escapeHtml(prefillVerifyUrl)}">${escapeHtml(t("btnVerifyOwnershipGo"))}</button>
            </div>`))
      : "";
    area.innerHTML = `
      <div class="glass-card">
        <h3 class="section-title">${escapeHtml(t("appAuditTitle"))} ${pillHtml}</h3>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("auditAppName"))}</span><span class="kv-val">${escapeHtml(formatDisplayAppName(a.domain || a.url || data.url, a.appName))}</span></div>
        ${linkedOriginHtml}
        ${linkedOwnerHtml}
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(a.httpsOk)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkValidation"))}</span><span class="kv-val">${pinetCheckVal(a.validationKeyOk)}</span></div>
        <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkPiSdk"))}</span><span class="kv-val">${pinetCheckVal(a.piSdkOk)}</span></div>
        ${pinetLookalikeHtml}
        ${pinetTitleMissingHtml}
        ${pinetNoticeHtml}
        ${externalSiteNoteHtml}
        ${certActionHtml}
      </div>
    `;
  }

  function getApiWorkerOrigin() {
    if (typeof window !== "undefined" && window.PROOFPASS_NET && window.PROOFPASS_NET.isMainnet) {
      return "https://proofpass-mainnet.hriguisofiane.workers.dev";
    }
    return "https://proofpass-testnet.hriguisofiane.workers.dev";
  }

  function buildSignedTrustSnippet(username) {
    const apiOrigin = getApiWorkerOrigin();
    const u = String(username || "Pepe08087").replace(/^@+/, "").trim() || "Pepe08087";
    return `const [trust, jwks] = await Promise.all([\n  fetch("${apiOrigin}/api/v1/trust?username=${encodeURIComponent(u)}").then(r => r.json()),\n  fetch("${apiOrigin}/.well-known/proofpass-keys.json").then(r => r.json()),\n]);`;
  }

  function syncOpenApiSnippets() {
    const snippetEl = document.getElementById("apiSignedSnippet");
    if (!snippetEl) return;
    const u = (state.authenticated && state.passport && state.passport.username) ? state.passport.username : "Pepe08087";
    snippetEl.textContent = buildSignedTrustSnippet(u);
  }

  async function tryLiveApi() {
    syncOpenApiSnippets();
    const pre = document.getElementById("apiJsonPreview");
    const u = (state.authenticated && state.passport.username) ? state.passport.username : "Pepe08087";
    pre.textContent = t("loading");
    try {
      const res = await fetch(`/api/v1/verify/${encodeURIComponent(u)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.apiPreviewOffline = false;
      pre.textContent = JSON.stringify(data, null, 2);
    } catch (_) {
      state.apiPreviewOffline = true;
      renderOfflineApiPreview();
    }
  }

  function renderOfflineApiPreview() {
    const pre = document.getElementById("apiJsonPreview");
    if (pre) pre.textContent = JSON.stringify({
        ok: false,
        error: t("apiConnectionError"),
        network: (window.PROOFPASS_NET ? window.PROOFPASS_NET.network : "pi-testnet"),
        phase2SorobanReady: false,
        phase2Roadmap: {
          status: "planned",
          label: t("phase2Label"),
          items: ["NIST ML-DSA (Dilithium)", "Soroban Rust/WASM"],
        },
    }, null, 2);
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

  async function copyText(text, successMessage) {
    const value = String(text || "");
    if (!value) return { ok: false, manual: false };
    const box = document.getElementById("manualCopyBox");
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(value);
        if (box && box.classList) box.classList.add("hidden");
        showToast(successMessage || t("toastCopied"), 2800);
        return { ok: true, manual: false };
      } catch (_) {
        showManualCopyFallback(value);
        return { ok: false, manual: true };
      }
    }
    showManualCopyFallback(value);
    return { ok: false, manual: true };
  }


  function formatDisplayAppName(domain, rawName) {
    const cleanDomain = String(domain || "")
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, "");
    const candidate = String(rawName || "").trim();
    if (candidate) return candidate;
    return cleanDomain || "—";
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
      box.innerHTML = `<p class="muted-note" style="color:#fda4af;">${escapeHtml(t(data?.messageKey || "domainScanError"))}</p>`;
      return;
    }
    if (data.official_pi_domain || data.officialPiDomain) {
      box.innerHTML = `
        <div class="eco-head" style="margin-bottom:6px;flex-wrap:wrap;">
          <strong>${escapeHtml(formatDisplayAppName(data.domain, data.appName))}</strong>
          <span class="pill pill-net official-pi-badge">✓ ${escapeHtml(t("officialPiDomainBadge"))}</span>
        </div>
        <div class="cred-domain-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="mono cred-domain-val" dir="ltr">${escapeHtml(data.domain || "")}</span></div>
        <div class="official-pi-note">ℹ ${escapeHtml(t("officialPiConnectBlockedNote"))}</div>
      `;
      return;
    }

    const mark = (ok) => (ok ? "✓" : "✕");
    const summary = String(t("checksPassedSummary")).replace("{n}", numberText(data.checksPassed || 0));
    const pinetHintHtml = data.pinetHint && !data.allChecksPassed
      ? `<div class="pinet-hint-box">${escapeHtml(t("pinetHintMsg"))}</div>`
      : "";
    const proveBtnHtml = data.allChecksPassed && !data.alreadyVerified
      ? `<button id="btnStartOwnership" class="btn btn-primary btn-sm" type="button" style="margin-top:10px;width:100%;">${escapeHtml(t("btnProveOwnership"))}</button>`
      : (data.alreadyVerified
          ? `<p class="muted-note" style="color:#34d399;margin-top:8px;">✓ ${escapeHtml(t("statusDomainVerified"))}</p>`
          : "");

    box.innerHTML = `
      <div class="eco-head" style="margin-bottom:6px;">
        <strong>${escapeHtml(formatDisplayAppName(data.domain, data.appName))}</strong>
        <span class="pill ${data.allChecksPassed ? "pill-net" : "pill-warn"}">${escapeHtml(summary)}</span>
      </div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(data.httpsOk)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkValidation"))}</span><span class="kv-val">${mark(data.validationKeyOk)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkPiSdk"))}</span><span class="kv-val">${mark(data.piSdkOk)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblStatus"))}</span><span class="kv-val">${escapeHtml(formatAppStatusLabel(data.existingStatus || "pending_ownership"))}</span></div>
      ${pinetHintHtml}
      ${proveBtnHtml}
    `;

    const proveBtn = document.getElementById("btnStartOwnership");
    if (proveBtn) {
      proveBtn.addEventListener("click", () => startDomainOwnershipChallenge(state.connectScan?.appUrl, false, proveBtn));
    }
  }

  async function runConnectAppScan() {
    const input = document.getElementById("connectAppUrlInput");
    const urlVal = input ? input.value.trim() : "";
    if (!urlVal) {
      showToast(t("toastError"), 2800);
      return { ok: false };
    }
    const scanBtn = document.getElementById("btnScanConnectApp");
    const stepOwn = document.getElementById("connectStepOwnership");
    const stepDone = document.getElementById("connectStepDone");
    if (stepOwn) stepOwn.classList.add("hidden");
    if (stepDone) stepDone.classList.add("hidden");

    setButtonBusy(scanBtn, true, t("btnScanningApp"));
    try {
      const res = await fetch("/api/v1/apps/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: urlVal }),
      });
      const data = await res.json();
      state.connectScan = data.ok ? data : { messageKey: backendErrorKey(res.status, "domainScanError", data) };
      renderConnectScanResult(state.connectScan);
      return data;
    } catch (_) {
      state.connectScan = { messageKey: "apiConnectionError" };
      renderConnectScanResult(state.connectScan);
      return { ok: false };
    } finally {
      setButtonBusy(scanBtn, false, t("btnScanApp"));
    }
  }

  async function startDomainOwnershipChallenge(url = state.connectScan?.appUrl, renew = false, button = null) {
    if (!url || (!renew && !state.connectScan?.allChecksPassed)) return { ok: false };
    const restoreLabel = button ? (button.dataset?.idleLabel || button.textContent || t(renew ? "btnRenewApp" : "btnProveOwnership")) : "";
    setButtonBusy(button, true, t("loading"));
    try {
      if (!state.authenticated || !state.sessionToken) {
        showToast(t("connectSignInNeeded"), 3600);
        await authenticatePi();
        if (!state.authenticated || !state.sessionToken) return { ok: false, authRequired: true };
      }

      const token = state.sessionToken;
      const res = await fetch("/api/v1/apps/challenge", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.sessionToken}`,
        },
        body: JSON.stringify({ url, renew }),
      });
      const data = await res.json();
      if (token !== state.sessionToken) return { ok: false };
      if (!res.ok || !data.ok) {
        showToast(t(backendErrorKey(res.status, data.alreadyVerified ? "domainProofAlready" : "domainScanError", data)), 4000);
        return data;
      }
      state.connectChallenge = data;
      const stepOwn = document.getElementById("connectStepOwnership");
      const fileBox = document.getElementById("ownershipFilePathBox");
      const tokBox = document.getElementById("ownershipTokenBox");
      const metaBox = document.getElementById("ownershipMetaTagBox");
      const expiry = document.getElementById("ownershipTokenExpiry");
      if (expiry) expiry.textContent = formatLocalDateTime(data.tokenExpiresAt);
      if (fileBox) fileBox.textContent = data.verificationUrl || data.verificationFilePath;
      if (tokBox) tokBox.textContent = data.verificationToken;
      if (metaBox) metaBox.textContent = data.verificationMetaTag || `<meta name="proofpass-verify" content="${data.verificationToken}">`;
      state.ownershipStatusKey = null;
      renderOwnershipStatus();
      document.getElementById("connectStepDone")?.classList.add("hidden");
      if (stepOwn) {
        stepOwn.classList.remove("hidden");
        stepOwn.scrollIntoView?.({ block: "start" });
      }
      void loadMyApps();
      return data;
    } catch (_) {
      showToast(t("apiConnectionError"), 3600);
      return { ok: false };
    } finally {
      setButtonBusy(button, false, restoreLabel);
    }
  }

  function renderOwnershipStatus() {
    const msgBox = document.getElementById("ownershipStatusMsg");
    if (msgBox) msgBox.textContent = state.ownershipStatusKey ? t(state.ownershipStatusKey) : "";
  }

  function getBadgeApiOrigin() {
    const host = String((typeof window !== "undefined" && window.location && window.location.hostname) || "").toLowerCase();
    const isMainnet = Boolean(
      (window.PROOFPASS_NET && window.PROOFPASS_NET.isMainnet) ||
      host.includes("proofpass-mainnet") ||
      host === "proofpass5829.pinet.com"
    );
    return isMainnet
      ? "https://proofpass-mainnet.hriguisofiane.workers.dev"
      : "https://proofpass-testnet.hriguisofiane.workers.dev";
  }

  function syncGuideBadgeExample() {
    const el = document.getElementById("guideBadgeCodeHtml");
    if (!el) return;
    const publicOrigin = getPublicShareOrigin();
    const apiOrigin = getBadgeApiOrigin();
    el.textContent = `<a href="${publicOrigin}/?app=your-app.com" target="_blank" rel="noopener noreferrer"><img src="${apiOrigin}/api/v1/badge/your-app.com.svg" alt="Verified Domain" height="36" /></a>`;
  }

  function badgeMarkup(app) {
    const badge = `${app.badgeUrl}?lang=${state.lang}`;
    const publicVerifyHref = app?.domain
      ? `${getPublicShareOrigin()}/?app=${encodeURIComponent(app.domain)}`
      : app.verifyPageUrl;
    return `<a href="${escapeHtml(publicVerifyHref)}" target="_blank" rel="noopener noreferrer"><img src="${escapeHtml(badge)}" alt="${escapeHtml(t("guideBadgeTitle"))}" height="36" /></a>`;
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
    if (preview) preview.innerHTML = badgeMarkup(app);
    if (codeBox) codeBox.textContent = badgeMarkup(app);
  }

  async function verifyDomainOwnershipNow() {
    if (!state.connectChallenge || !state.connectChallenge.domain) return { ok: false };
    if (!state.authenticated || !state.sessionToken) {
      showToast(t("connectSignInNeeded"), 3600);
      return { ok: false };
    }
    const button = document.getElementById("btnVerifyOwnershipNow");
    const token = state.sessionToken;
    const challenge = state.connectChallenge;
    setButtonBusy(button, true, t("loading"));
    state.ownershipStatusKey = "loading";
    renderOwnershipStatus();
    try {
      const res = await fetch("/api/v1/apps/verify-ownership", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.sessionToken}`,
        },
        body: JSON.stringify({ domain: challenge.domain }),
      });
      const data = await res.json();
      if (token !== state.sessionToken || challenge !== state.connectChallenge) return { ok: false };
      if (!res.ok || !data.ok || !data.app) {
        state.ownershipStatusKey = domainErrorKey(res.status, data);
        renderOwnershipStatus();
        showToast(t(state.ownershipStatusKey), 4200);
        return data;
      }
      state.connectChallenge = null;
      state.ownershipStatusKey = null;
      renderConnectedAppSuccess(data.app);
      showToast(t("connectedDoneTitle"), 3600);
      await Promise.all([loadConnectedAppsList(), loadMyApps(), refreshMyPassport()]);
      return data;
    } catch (_) {
      state.ownershipStatusKey = "apiConnectionError";
      renderOwnershipStatus();
      showToast(t("apiConnectionError"), 3600);
      return { ok: false };
    } finally {
      setButtonBusy(button, false, t("btnVerifyNow"));
    }
  }

  function resetPrivateAppState() {
    state.myAppsRequest += 1;
    state.myApps = null;
    state.myAppsError = false;
    state.expandedMyAppIds.clear();
    state.confirmingRemoveAppId = null;
    state.passportCardSelectedAppDomain = null;
    state.passportCardModalContext = null;
    state.connectChallenge = null;
    state.connectVerifiedApp = null;
    document.getElementById("connectStepOwnership")?.classList.add("hidden");
    document.getElementById("connectStepDone")?.classList.add("hidden");
    renderMyApps();
    if (state.verifyResult && state.verifyResult.mode === "app" && state.activeTab === "verify") {
      renderVerifyResult();
    }
  }

  function renderMyApps() {
    const list = document.getElementById("myAppsList");
    const signIn = document.getElementById("btnMyAppsSignIn");
    if (!list || !signIn) return;
    signIn.classList.toggle("hidden", state.authenticated);
    if (!state.authenticated) { list.innerHTML = ""; return; }
    if (state.myAppsError) {
      list.innerHTML = `<p class="muted-note">${escapeHtml(t("apiConnectionError"))}</p><button type="button" class="btn btn-glass btn-sm" data-app-action="retry">${escapeHtml(t("myAppsRetry"))}</button>`;
      return;
    }
    if (!state.myApps || !state.myApps.length) {
      list.innerHTML = `<p class="muted-note">${escapeHtml(t(state.myApps ? "myAppsEmpty" : "loading"))}</p>`;
      return;
    }
    list.innerHTML = state.myApps.map((app, index) => {
      const domainCert = findUserDomainCertificate(app.domain);
      const canRemovePending = Boolean(!app.verified && app.status === "pending_ownership" && !domainCert && app.id);
      const isConfirmingRemove = Boolean(canRemovePending && state.confirmingRemoveAppId === app.id);
      const appKey = String(app.id || app.domain || index);
      const isExpanded = Boolean(state.expandedMyAppIds.has(appKey) || isConfirmingRemove);
      const primaryHost = resolveVerifiedAppDisplayHost(app) || app.domain || "";
      const actionsHtml = app.verified
        ? `<div class="my-app-actions-grid">
            <button type="button" class="btn btn-glass btn-sm" data-app-index="${index}" data-app-action="renew">${escapeHtml(t(app.challengePending ? "btnRestartAppProof" : "btnRenewApp"))}</button>
            <a class="btn btn-glass btn-sm" href="${escapeHtml(app.verifyPageUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(t("btnOpenVerifyPage"))}</a>
            <button type="button" class="btn btn-glass btn-sm" data-app-index="${index}" data-app-action="copy">${escapeHtml(t("btnCopyBadge"))}</button>
            <button type="button" class="btn btn-glass btn-sm" data-app-index="${index}" data-app-action="pinet-toggle">${escapeHtml(t(app.pinetDomain ? "btnEditPinet" : "btnLinkPinet"))}</button>
          </div>`
        : `<div class="compact-actions">
            <button type="button" class="btn btn-glass btn-sm" data-app-index="${index}" data-app-action="renew">${escapeHtml(t(app.challengePending || app.status === "pending_ownership" ? "btnRestartAppProof" : "btnRenewApp"))}</button>
            <a class="btn btn-glass btn-sm" href="${escapeHtml(app.verifyPageUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(t("btnOpenVerifyPage"))}</a>
            ${canRemovePending ? `<button type="button" class="btn btn-glass btn-sm btn-remove-pending" data-app-index="${index}" data-app-action="remove-prompt">${escapeHtml(t("btnRemovePendingApp"))}</button>` : ""}
          </div>`;
      const removeConfirmHtml = isConfirmingRemove
        ? `<div class="remove-confirm-bar" data-remove-confirm="${index}">
            <span class="remove-confirm-text">${escapeHtml(t("confirmRemovePendingApp"))}</span>
            <div class="remove-confirm-actions">
              <button type="button" class="btn btn-glass btn-sm" data-app-index="${index}" data-app-action="remove-cancel">${escapeHtml(t("btnCancelRemove"))}</button>
              <button type="button" class="btn btn-danger-subtle btn-sm" data-app-index="${index}" data-app-action="remove-confirm">${escapeHtml(t("btnConfirmRemove"))}</button>
            </div>
          </div>`
        : "";
      return `
      <div class="eco-card my-app-card${isExpanded ? " is-expanded" : ""}" data-my-app-key="${escapeHtml(appKey)}">
        <div class="my-app-summary" data-app-index="${index}" data-app-action="toggle-expand" role="button" tabindex="0" aria-expanded="${isExpanded ? "true" : "false"}">
          <div class="my-app-summary-top">
            <strong class="my-app-title">${escapeHtml(formatDisplayAppName(app.domain, app.appName))}</strong>
            <span class="pill ${app.verified ? "pill-net" : "pill-warn"}">${escapeHtml(formatAppStatusLabel(app.status))}</span>
          </div>
          <div class="my-app-summary-bottom">
            <span class="mono my-app-host" dir="ltr">${escapeHtml(primaryHost)}</span>
            <button type="button" class="btn btn-glass my-app-toggle-btn" data-app-index="${index}" data-app-action="toggle-expand" aria-expanded="${isExpanded ? "true" : "false"}">
              <span>${escapeHtml(t(isExpanded ? "btnHideApp" : "btnManageApp"))}</span>
              <span class="my-app-chevron" aria-hidden="true">${isExpanded ? "▴" : "▾"}</span>
            </button>
          </div>
        </div>
        <div class="my-app-details${isExpanded ? "" : " hidden"}" data-app-details="${index}">
          ${app.pinetDomain && app.domain && app.pinetDomain !== app.domain ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(app.domain)}</span></div>` : ""}
          ${app.pinetDomain ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("lblPinetLink"))}</span><span class="kv-val mono" dir="ltr">${escapeHtml(app.pinetDomain)}</span></div>` : ""}
          ${app.expiresAt ? `<div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("lblExpiresDate"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(formatLocalDateTime(app.expiresAt))}</span></div>` : ""}
          ${app.challengePending ? `<p class="muted-note">${escapeHtml(t("appRenewalPending"))}</p>` : ""}
          ${actionsHtml}
          ${removeConfirmHtml}
          ${app.verified ? (domainCert ? `<div class="cert-action-row">
            <a class="btn btn-verified-pill btn-sm" href="${escapeHtml(credentialLink(domainCert.id))}" data-open-credential="${escapeHtml(domainCert.id)}">${escapeHtml(t("appAlreadyCertifiedBtn"))}</a>
            <button type="button" class="btn btn-refresh-free btn-sm" data-refresh-cert-domain="${escapeHtml(app.domain)}" data-refresh-cert-id="${escapeHtml(domainCert.id)}">${escapeHtml(t("btnFreeScoreRefresh"))}</button>
          </div>` : `<div class="cert-action-row">
            <button type="button" class="btn btn-primary btn-sm" data-stamp-domain="${escapeHtml(app.domain)}" data-stamp-score="${escapeHtml(String(app.trustScore || 100))}">${escapeHtml(t("btnStampAppCert"))}</button>
          </div>`) : ""}
          ${app.verified ? `<div class="pinet-link-row hidden" data-pinet-editor="${index}">
            <input type="url" class="input-field pinet-link-input" dir="ltr" data-pinet-input="${index}" value="${escapeHtml(app.pinetDomain ? `https://${app.pinetDomain}` : "")}" placeholder="https://yourapp1234.pinet.com" />
            <button type="button" class="btn btn-primary btn-sm" data-app-index="${index}" data-app-action="pinet-save">${escapeHtml(t("btnSavePinet"))}</button>
          </div>` : ""}
        </div>
      </div>`;
    }).join("");
  }

  function toggleMyAppCard(indexOrKey) {
    const idx = typeof indexOrKey === "number" ? indexOrKey : -1;
    const app = idx >= 0 ? state.myApps?.[idx] : (state.myApps || []).find((a) => String(a.id || a.domain) === String(indexOrKey));
    const appKey = app ? String(app.id || app.domain || idx) : String(indexOrKey || "");
    if (!appKey) return false;
    let expanded;
    if (state.expandedMyAppIds.has(appKey)) {
      state.expandedMyAppIds.delete(appKey);
      if (app && state.confirmingRemoveAppId === app.id) state.confirmingRemoveAppId = null;
      expanded = false;
    } else {
      state.expandedMyAppIds.add(appKey);
      expanded = true;
    }
    renderMyApps();
    return expanded;
  }

  async function removePendingApp(index, button) {
    const app = state.myApps?.[index];
    if (!app || !app.id || !state.authenticated || !state.sessionToken) return { ok: false };
    if (button) setButtonBusy(button, true, t("loading"));
    try {
      const res = await fetch(`/api/v1/ecosystem/apps/${encodeURIComponent(app.id)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${state.sessionToken}` },
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.ok) {
        if (res.status === 403 || res.status === 409) {
          showToast(t("toastRemoveAppRejected"), 3400);
          state.confirmingRemoveAppId = null;
          void loadMyApps();
        } else {
          showToast(t("toastError"), 3200);
        }
        return { ok: false, status: res.status, data };
      }
      state.myApps = (state.myApps || []).filter((item) => item.id !== app.id);
      state.confirmingRemoveAppId = null;
      renderMyApps();
      showToast(t("toastPendingAppRemoved"), 2800);
      return { ok: true, id: app.id };
    } catch (_) {
      showToast(t("apiConnectionError"), 3000);
      return { ok: false };
    } finally {
      if (button) setButtonBusy(button, false, t("btnConfirmRemove"));
    }
  }


  async function saveAppPinetLink(index, button) {
    const app = state.myApps?.[index];
    if (!app || !state.authenticated || !state.sessionToken) return;
    const input = document.querySelector(`[data-pinet-input="${index}"]`);
    const pinetUrl = input ? input.value.trim() : "";
    setButtonBusy(button, true, t("loading"));
    try {
      const res = await fetch("/api/v1/apps/pinet-link", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.sessionToken}`,
        },
        body: JSON.stringify({ domain: app.domain, pinetUrl }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        const msgKey = res.status === 409 ? "pinetLinkConflict" : (res.status === 400 ? "pinetLinkInvalid" : "toastError");
        showToast(t(msgKey), 3400);
        return;
      }
      if (data.app) state.myApps[index] = data.app;
      renderMyApps();
      showToast(t(data.pinetDomain ? "pinetLinkSaved" : "pinetLinkCleared"), 2800);
    } catch (_) {
      showToast(t("apiConnectionError"), 3000);
    } finally {
      setButtonBusy(button, false, t("btnSavePinet"));
    }
  }

  async function loadMyApps() {
    if (!state.authenticated || !state.sessionToken) { renderMyApps(); return; }
    const request = ++state.myAppsRequest;
    try {
      const res = await fetch("/api/v1/apps/mine", { headers: { Authorization: `Bearer ${state.sessionToken}` } });
      if (!res.ok) throw new Error("My apps unavailable");
      const data = await res.json();
      if (state.myAppsRequest !== request) return;
      state.myApps = data.apps || [];
      state.myAppsError = false;
    } catch (_) {
      if (state.myAppsRequest !== request) return;
      state.myAppsError = true;
    }
    renderMyApps();
    if (state.verifyResult && state.verifyResult.mode === "app" && state.activeTab === "verify") {
      renderVerifyResult();
    }
  }

  function renderPublicCredential() {
    const { credential, error } = state.publicCredential;
    const area = document.getElementById("verifyResultArea");
    const row = (key, value, full = false) => `<div class="kv-row"><span class="kv-key">${escapeHtml(t(key))}</span><bdi class="kv-val ${full ? "proof-value" : ""}">${escapeHtml(value)}</bdi></div>`;
    const dateRow = (key, value) => `<div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t(key))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(formatLocalDateTime(value))}</span></div>`;
    if (!credential) {
      area.innerHTML = `<div class="glass-card"><p class="muted-note">${escapeHtml(t(error || "loading"))}</p></div>`;
      return;
    }
    const c = credential;
    const network = networkName(c.payment_network);
    const isOwnedDomainCert = Boolean(state.authenticated && c.domain && state.passport?.credentials?.some((x) => x.id === c.id));
    area.innerHTML = `
      <div class="glass-card">
        <h2 class="section-title">${escapeHtml(t("credentialPageTitle"))}</h2>
        <p><strong>${escapeHtml(credentialTitle(c))}</strong></p>
        ${c.domain ? row("credentialDomainLabel", c.domain) : ""}
        ${c.trust_score !== null && c.trust_score !== undefined ? row("credentialScoreLabel", `${numberText(Number(c.trust_score))} / ${numberText(100)}`) : ""}
        ${c.score_refreshed_at ? dateRow("credentialRefreshedLabel", c.score_refreshed_at) : ""}
        ${dateRow("credentialDate", c.issued_at)}
        ${row("credentialNetwork", network)}
        ${row("credentialAmount", c.payment_network ? formatCredentialAmount(c) : numberText(c.amount_pi))}
        ${row("proofHashLabel", c.proof_hash, true)}
        ${row("txHashLabel", c.txid, true)}
        <div class="compact-actions">
          ${c.explorerUrl ? `<a href="${escapeHtml(c.explorerUrl)}" class="btn btn-glass btn-sm" target="_blank" rel="noopener noreferrer">${escapeHtml(t("btnOpenExplorer"))}</a>` : ""}
          <button class="btn btn-glass btn-sm" type="button" data-copy-credential="${escapeHtml(c.id)}">${escapeHtml(t("credentialCopy"))}</button>
          ${isOwnedDomainCert ? `<button class="btn btn-refresh-free btn-sm" type="button" data-refresh-cert-domain="${escapeHtml(c.domain)}" data-refresh-cert-id="${escapeHtml(c.id)}">${escapeHtml(t("btnFreeScoreRefresh"))}</button>` : ""}
        </div>
      </div>`;
  }

  async function openPublicCredential(id) {
    switchTab("verify");
    const request = {};
    state.verifyRequest += 1;
    state.verifyResult = null;
    state.publicCredential = request;
    renderPublicCredential();
    try {
      const res = await fetch(`/api/v1/credentials/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (state.publicCredential !== request) return;
      state.publicCredential = res.ok && data.credential ? { credential: data.credential } : {
        error: res.status === 404 ? "credentialNotFound" : "apiConnectionError",
      };
    } catch (_) {
      if (state.publicCredential !== request) return;
      state.publicCredential = { error: "apiConnectionError" };
    }
    renderPublicCredential();
  }

  function renderConnectedAppsList(apps) {
    const container = document.getElementById("connectedAppsDynamicList");
    if (!container) return;
    const activeApps = (Array.isArray(apps) ? apps : []).filter(
      (app) => app && app.status === "verified" && app.verified !== false
    );
    if (!activeApps.length) {
      container.innerHTML = `<p class="muted-note" style="margin:0;">${escapeHtml(t("connectedAppsEmpty"))}</p>`;
      return;
    }
    container.innerHTML = activeApps.map((app) => {
      const primaryHost = resolveVerifiedAppDisplayHost(app) || app.domain || "";
      return `
        <div class="eco-card">
          <div class="eco-head">
            <div class="eco-name">${escapeHtml(formatDisplayAppName(app.domain, app.appName))}</div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
              ${app.ownerIsGoldPartner ? `<span class="pill pill-gold">${escapeHtml(t("tierGoldPartner"))}</span>` : ""}
              <span class="pill pill-net">${escapeHtml(formatAppStatusLabel(app.status))}</span>
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-top:6px;">
            <span class="mono public-app-domain" dir="ltr">${escapeHtml(primaryHost)}</span>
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
    const verifiedDate = formatLocalDateTime(app.verifiedAt);
    const expiresDate = formatLocalDateTime(app.expiresAt);
    const primaryHost = resolveVerifiedAppDisplayHost(app) || app.domain || "";
    const rawAppEnv = String(app.app_environment || app.appEnvironment || "").trim().toLowerCase();
    const appEnv = rawAppEnv === "mainnet" ? "mainnet" : (rawAppEnv === "testnet" ? "testnet" : "dynamic");
    const envPillClass = appEnv === "mainnet"
      ? "env-mainnet"
      : (appEnv === "testnet" ? "env-testnet" : "env-dynamic");
    const envPillLabel = appEnv === "mainnet"
      ? t("appEnvMainnet")
      : (appEnv === "testnet" ? t("appEnvTestnet") : t("appEnvDynamic"));
    const bp = app.blockchain_proof || app.blockchainProof || null;
    const bpTxid = bp && bp.txid ? String(bp.txid).trim() : "";
    const bpExplorerUrl = bp && (bp.explorer_url || bp.explorerUrl)
      ? String(bp.explorer_url || bp.explorerUrl).trim()
      : "";
    const bpLedgerRow = (bp && bp.ledger !== null && bp.ledger !== undefined && String(bp.ledger).trim() !== "")
      ? `<div class="kv-row"><span class="kv-key">${escapeHtml(t("ledgerLabel"))}</span><span class="kv-val mono ltr-num" dir="ltr">#${escapeHtml(String(bp.ledger))}</span></div>`
      : "";
    const bpExplorerBtn = bpExplorerUrl
      ? `<a href="${escapeHtml(bpExplorerUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-glass public-app-explorer-btn">${escapeHtml(t("btnOpenExplorer"))}</a>`
      : "";
    const blockchainProofHtml = bpTxid
      ? `<div class="public-app-proof-box">
          <h3 class="section-title public-app-proof-title">${escapeHtml(t("blockchainProofTitle"))}</h3>
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("statusLabel"))}</span><span class="kv-val">${escapeHtml(t("statusSuccess"))}</span></div>
          ${bpLedgerRow}
          <div class="kv-row"><span class="kv-key">${escapeHtml(t("txHashLabel"))}</span><span class="kv-val mono public-app-txhash" dir="ltr">${escapeHtml(bpTxid.slice(0, 18))}...</span></div>
          ${bpExplorerBtn}
        </div>`
      : "";
    body.innerHTML = `
      <div class="eco-head" style="margin-bottom:8px;">
        <strong>${escapeHtml(formatDisplayAppName(app.domain, app.appName))}</strong>
        <span class="pill ${pillClass}">${escapeHtml(formatAppStatusLabel(app.status))}</span>
      </div>
      <div class="badge-preview-box" style="margin-bottom:10px;">
        <img src="${escapeHtml(app.badgeUrl)}?lang=${escapeHtml(state.lang)}" alt="${escapeHtml(formatAppStatusLabel(app.status))}" height="36" />
      </div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblDomain"))}</span><span class="kv-val mono public-app-domain" dir="ltr">${escapeHtml(primaryHost)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("lblStatus"))}</span><span class="kv-val">${escapeHtml(formatAppStatusLabel(app.status))}</span></div>
      <div class="kv-row app-env-row"><span class="kv-key">${escapeHtml(t("lblAppEnvironment"))}</span><span class="kv-val"><span class="pill app-env-pill ${envPillClass}" data-app-env="${escapeHtml(appEnv)}">${escapeHtml(envPillLabel)}</span></span></div>
      <div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("lblVerifiedDate"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(verifiedDate)}</span></div>
      <div class="kv-row cred-date-row"><span class="kv-key">${escapeHtml(t("lblExpiresDate"))}</span><span class="kv-val pp-timestamp" dir="ltr">${escapeHtml(expiresDate)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkHttps"))}</span><span class="kv-val">${mark(app.checks && app.checks.httpsOk)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkValidation"))}</span><span class="kv-val">${mark(app.checks && app.checks.validationKeyOk)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t("checkPiSdk"))}</span><span class="kv-val">${mark(app.checks && app.checks.piSdkOk)}</span></div>
      ${blockchainProofHtml}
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
    state.publicVerifyApp = null;
    state.publicAppMessage = "loading";
    if (body) body.textContent = t(state.publicAppMessage);

    try {
      const res = await fetch(`/api/v1/apps/${encodeURIComponent(domain)}`);
      const data = await res.json();
      if (!res.ok || !data.ok || !data.found || !data.app) {
        state.publicVerifyApp = null;
        state.publicAppMessage = backendErrorKey(res.status, "appNotRegistered", data);
        if (body) body.textContent = t(state.publicAppMessage);
        return data;
      }
      state.publicVerifyApp = data.app;
      state.publicAppMessage = null;
      renderPublicAppVerification(data.app);
      return data;
    } catch (_) {
      state.publicAppMessage = "apiConnectionError";
      if (body) body.textContent = t(state.publicAppMessage);
      return { ok: false };
    }
  }

  function bindEvents() {
    document.addEventListener("visibilitychange", () => {
      if (document.hidden || !state.authenticated) return;
      void refreshMyPassport();
      if (state.activeTab === "ecosystem") void loadMyApps();
    });
    document.addEventListener("click", (event) => {
      const langOption = event.target.closest?.("[data-select-lang]");
      if (langOption) {
        event.stopPropagation();
        setLanguage(langOption.getAttribute("data-select-lang"));
        return;
      }
      if (!event.target.closest?.(".lang-picker")) {
        closeLangDropdown();
      }
      const rescanSecureBtn = event.target.closest?.("[data-rescan-secure-url]");
      if (rescanSecureBtn) {
        rescanSecureHttpsUrl(rescanSecureBtn.getAttribute("data-rescan-secure-url") || "");
        return;
      }
      const rescanOfficialBtn = event.target.closest?.("[data-rescan-official-url]");
      if (rescanOfficialBtn) {
        rescanSecureHttpsUrl(rescanOfficialBtn.getAttribute("data-rescan-official-url") || "");
        return;
      }
      const verifyOwnerBtn = event.target.closest?.("[data-verify-ownership-url]");
      if (verifyOwnerBtn) {
        openEcosystemVerifyOwnership(verifyOwnerBtn.getAttribute("data-verify-ownership-url") || "");
        return;
      }
      const stampBtn = event.target.closest?.("[data-stamp-domain]");
      if (stampBtn) {
        const domain = stampBtn.getAttribute("data-stamp-domain");
        const scoreAttr = stampBtn.getAttribute("data-stamp-score");
        void startVerificationPayment({
          type: "credential_stamp",
          domain,
          trustScore: scoreAttr !== null ? Number(scoreAttr) : undefined,
        });
        return;
      }
      const refreshBtn = event.target.closest?.("[data-refresh-cert-domain]");
      if (refreshBtn) {
        void refreshDomainCertificateScore(
          refreshBtn.getAttribute("data-refresh-cert-domain"),
          refreshBtn.getAttribute("data-refresh-cert-id"),
          refreshBtn
        );
        return;
      }
      const sharePhishBtn = event.target.closest?.("[data-share-phishing-domain]");
      if (sharePhishBtn) {
        const domain = sharePhishBtn.getAttribute("data-share-phishing-domain") || "";
        const payload = buildPhishingSharePayload(domain);
        if (typeof window.Pi !== "undefined" && typeof window.Pi.openShareDialog === "function") {
          try {
            window.Pi.openShareDialog(t("brandName"), payload.fullText);
            return;
          } catch (_) {}
        }
        if (typeof navigator !== "undefined" && typeof navigator.share === "function") {
          void navigator.share({ title: t("brandName"), text: payload.warningText, url: payload.origin }).catch((err) => {
            if (!err || err.name !== "AbortError") void copyText(payload.fullText);
          });
          return;
        }
        void copyText(payload.fullText);
        return;
      }
      const copyAttHashBtn = event.target.closest?.("[data-copy-attestation-hash]");
      if (copyAttHashBtn) {
        const fullHash = getPassportAttestationInfo(state.passport).proofHash;
        if (fullHash) void copyText(fullHash);
        return;
      }
      const openLink = event.target.closest?.("[data-open-credential]");
      if (openLink && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
        event.preventDefault();
        const cid = openLink.dataset.openCredential;
        if (cid) {
          try {
            if (window.history && typeof window.history.replaceState === "function") {
              window.history.replaceState(null, "", `/?credential=${encodeURIComponent(cid)}`);
            }
          } catch (_) {}
          void openPublicCredential(cid);
          try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (_) {}
        }
        return;
      }
      const copyButton = event.target.closest?.("[data-copy-credential]");
      if (copyButton) void copyText(credentialLink(copyButton.dataset.copyCredential));
    });
    document.getElementById("btnScoreDomain")?.addEventListener("click", () => {
      const details = state.authenticated ? state.passport.trustScoreDetails : null;
      switchTab("ecosystem");
      const target = details?.domainBonus || details?.domainNeedsReverification ? "myAppsCard" : "connectAppCard";
      document.getElementById(target)?.scrollIntoView?.({ block: "start" });
    });
    document.getElementById("btnScoreNode")?.addEventListener("click", openNodeLookup);
    document.getElementById("btnMyAppsSignIn")?.addEventListener("click", authenticatePi);
    document.getElementById("btnCloseConnectOwnership")?.addEventListener("click", () => {
      document.getElementById("connectStepOwnership")?.classList.add("hidden");
      state.connectChallenge = null;
      state.ownershipStatusKey = null;
      renderOwnershipStatus();
    });
    document.getElementById("myAppsList")?.addEventListener("click", (event) => {
      const button = event.target.closest("[data-app-action]");
      if (!button) return;
      if (button.dataset.appAction === "retry") { void loadMyApps(); return; }
      const idx = Number(button.dataset.appIndex);
      const app = state.myApps?.[idx];
      if (!app) return;
      if (button.dataset.appAction === "toggle-expand") {
        toggleMyAppCard(idx);
        return;
      }
      if (button.dataset.appAction === "renew") void startDomainOwnershipChallenge(app.appUrl, true, button);
      if (button.dataset.appAction === "copy") void copyText(badgeMarkup(app));
      if (button.dataset.appAction === "pinet-toggle") {
        const ed = document.querySelector(`[data-pinet-editor="${button.dataset.appIndex}"]`);
        if (ed) ed.classList.toggle("hidden");
      }
      if (button.dataset.appAction === "pinet-save") void saveAppPinetLink(idx, button);
      if (button.dataset.appAction === "remove-prompt") {
        state.confirmingRemoveAppId = app.id || null;
        renderMyApps();
      }
      if (button.dataset.appAction === "remove-cancel") {
        state.confirmingRemoveAppId = null;
        renderMyApps();
      }
      if (button.dataset.appAction === "remove-confirm") {
        void removePendingApp(idx, button);
      }
    });
    document.getElementById("myAppsList")?.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      const summary = event.target.closest?.(".my-app-summary[data-app-action='toggle-expand']");
      if (!summary || event.target.tagName === "BUTTON") return;
      event.preventDefault();
      toggleMyAppCard(Number(summary.dataset.appIndex));
    });
    document.getElementById("btnLang").addEventListener("click", (event) => {
      event.stopPropagation();
      const dd = document.getElementById("langDropdown");
      const btn = document.getElementById("btnLang");
      if (dd && dd.classList) {
        renderLangDropdown();
        const willOpen = dd.classList.contains("hidden");
        dd.classList.toggle("hidden", !willOpen);
        if (btn && typeof btn.setAttribute === "function") {
          btn.setAttribute("aria-expanded", willOpen ? "true" : "false");
        }
      } else {
        setLanguage(state.lang === "ar" ? "en" : "ar");
      }
    });

    document.getElementById("btnCopyGoldBadge")?.addEventListener("click", () => {
      if (state.authenticated && state.passport?.username) {
        void copyText(buildGoldPartnerBadgeMarkup(state.passport.username));
      }
    });

    document.getElementById("ppFingerprintChip")?.addEventListener("click", () => {
      openAttestationModal();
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
      if (state.passport.verified) {
        // Duplicate Stamp Prevention: Passport already verified -> view/share stamp for FREE (never re-charge!)
        const creds = Array.isArray(state.passport.credentials) ? state.passport.credentials : [];
        const passportCred = creds.find((c) => c.type === "identity_verify" && /^[a-f0-9]{64}$/i.test(c.txid || "") && c.amount_pi > 0) || creds[0];
        showToast(t("passportAlreadyVerifiedToast"), 3400);
        if (passportCred && passportCred.id) {
          void openPublicCredential(passportCred.id);
        } else {
          document.getElementById("btnSharePassport")?.click();
        }
        return;
      }
      startVerificationPayment({ type: "identity_verify" });
    });
    document.getElementById("btnCopyVerifyLink").addEventListener("click", () => {
      if (!state.authenticated || !state.passport.username) {
        showToast(t("toastSignInFirst"), 3200);
        return;
      }
      copyText(getVerifyUrl(state.passport.username));
    });
    function openModalById(modalId) {
      const el = document.getElementById(modalId);
      if (el) el.classList.remove("hidden");
    }
    function closeModalById(modalId) {
      const el = document.getElementById(modalId);
      if (el) el.classList.add("hidden");
      if (modalId === "legalModal") state.openLegalKind = null;
    }
    document.querySelectorAll("[data-close-modal]").forEach((el) => {
      el.addEventListener("click", () => closeModalById(el.getAttribute("data-close-modal")));
    });
    const closeLegalTop = document.getElementById("btnCloseLegalModal");
    if (closeLegalTop) closeLegalTop.addEventListener("click", () => closeModalById("legalModal"));
    const closeLegalBottom = document.getElementById("btnCloseLegalBottom");
    if (closeLegalBottom) closeLegalBottom.addEventListener("click", () => closeModalById("legalModal"));
    const closeShareBtn = document.getElementById("btnCloseShareSheet");
    if (closeShareBtn) closeShareBtn.addEventListener("click", () => closeModalById("shareSheetModal"));
    const closeAttTop = document.getElementById("btnCloseAttestationModal");
    if (closeAttTop) closeAttTop.addEventListener("click", () => closeModalById("attestationModal"));
    const closeAttBottom = document.getElementById("btnCloseAttestationBottom");
    if (closeAttBottom) closeAttBottom.addEventListener("click", () => closeModalById("attestationModal"));
    const closeCardBtn = document.getElementById("btnClosePassportCardModal");
    if (closeCardBtn) closeCardBtn.addEventListener("click", () => closeModalById("passportCardModal"));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeLangDropdown();
        closeModalById("legalModal");
        closeModalById("shareSheetModal");
        closeModalById("attestationModal");
        closeModalById("passportCardModal");
      }
    });

    async function openLegalInModal(href, titleKey) {
      const modal = document.getElementById("legalModal");
      const titleEl = document.getElementById("legalModalTitle");
      const bodyEl = document.getElementById("legalModalBody");
      const kind = href.includes("terms") ? "terms" : "privacy";
      if (!modal || !bodyEl) {
        window.location.href = href;
        return;
      }
      state.openLegalKind = kind;
      if (renderLegalModalContent(kind)) {
        openModalById("legalModal");
        return;
      }
      if (typeof DOMParser === "undefined") {
        window.location.href = href;
        return;
      }
      if (titleEl) titleEl.textContent = t(titleKey);
      bodyEl.innerHTML = `<p class="muted-note">${escapeHtml(t("loading"))}</p>`;
      openModalById("legalModal");
      try {
        const res = await fetch(href, { cache: "no-cache" });
        if (!res.ok) throw new Error("fetch_failed");
        const html = await res.text();
        const doc = new DOMParser().parseFromString(html, "text/html");
        const sec = doc.getElementById(state.lang === "ar" ? "legal-ar" : "legal-en") || doc.querySelector("section");
        if (!sec) throw new Error("section_missing");
        const clone = sec.cloneNode(true);
        clone.removeAttribute("hidden");
        clone.querySelectorAll('a[href="/"]').forEach((a) => {
          const parentP = a.closest("p");
          if (parentP) parentP.remove();
          else a.remove();
        });
        bodyEl.innerHTML = clone.innerHTML;
        bodyEl.setAttribute("dir", state.lang === "ar" ? "rtl" : "ltr");
      } catch (_) {
        closeModalById("legalModal");
        window.location.href = href;
      }
    }

    document.querySelectorAll(".legal-footer a").forEach((link) => {
      link.addEventListener("click", (e) => {
        const href = link.getAttribute("href") || "";
        if (href === "/privacy.html" || href === "/terms.html") {
          e.preventDefault();
          void openLegalInModal(href, href.includes("privacy") ? "footerPrivacy" : "footerTerms");
        }
      });
    });

    function openQuickShareSheet(shareText, shareUrl) {
      const wa = document.getElementById("shareWhatsApp");
      const tg = document.getElementById("shareTelegram");
      const tw = document.getElementById("shareTwitterX");
      const cp = document.getElementById("btnShareCopyFallback");
      const fullMsg = `${shareText}\n${shareUrl}`;
      if (wa) wa.href = `https://wa.me/?text=${encodeURIComponent(fullMsg)}`;
      if (tg) tg.href = `https://t.me/share/url?url=${encodeURIComponent(shareUrl)}&text=${encodeURIComponent(shareText)}`;
      if (tw) tw.href = `https://twitter.com/intent/tweet?text=${encodeURIComponent(shareText)}&url=${encodeURIComponent(shareUrl)}`;
      if (cp) {
        cp.onclick = () => {
          closeModalById("shareSheetModal");
          copyText(shareUrl);
        };
      }
      openModalById("shareSheetModal");
    }

    async function sharePassportLinkOnly() {
      return sharePassportCardLink();
    }

    const shareBtn = document.getElementById("btnSharePassport");
    if (shareBtn) {
      shareBtn.addEventListener("click", async () => {
        if (!state.authenticated || !state.passport.username) {
          showToast(t("toastSignInFirst"), 3200);
          return;
        }
        const origHtml = shareBtn.innerHTML;
        setButtonBusy(shareBtn, true, t("btnGeneratingCard"));
        try {
          if (state.myApps === null && state.authenticated && state.sessionToken) {
            try { await loadMyApps(); } catch (_) {}
          }
          const card = await generatePassportCardPng(state.passport);
          const sharePayload = buildPassportCardSharePayload(state.passport, { featuredApp: card.featuredApp });
          const shareText = sharePayload.fullText;
          const shouldOpenSelectorModal = Array.isArray(card.verifiedApps) && card.verifiedApps.length >= 2;
          const canSharePngFile = Boolean(
            !shouldOpenSelectorModal &&
            card.file &&
            typeof navigator !== "undefined" &&
            typeof navigator.canShare === "function" &&
            typeof navigator.share === "function" &&
            navigator.canShare({ files: [card.file] })
          );
          if (canSharePngFile) {
            try {
              await navigator.share({
                files: [card.file],
                title: t("brandName"),
                text: shareText,
              });
              return;
            } catch (err) {
              if (err && err.name === "AbortError") return;
            }
          }
          openPassportCardPreviewModal(card, () => { void sharePassportCardLink(); }, state.passport);
        } catch (_) {
          await sharePassportLinkOnly();
        } finally {
          shareBtn.disabled = false;
          shareBtn.removeAttribute?.("aria-busy");
          shareBtn.classList?.remove("is-busy");
          if (typeof document.createElement === "function" && origHtml) {
            shareBtn.innerHTML = origHtml;
            const lbl = shareBtn.querySelector?.("[data-i18n='btnSharePassport']");
            if (lbl) lbl.textContent = t("btnSharePassport");
          } else {
            shareBtn.textContent = t("btnSharePassport");
          }
        }
      });
    }

    document.querySelectorAll(".mode-pills .mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-mode");
        if (mode === "node") {
          openNodeLookup();
        } else if (mode !== state.verifyMode) {
          state.verifyRequest += 1;
          state.verifyResult = null;
          state.publicCredential = null;
          document.getElementById("verifyResultArea").innerHTML = "";
          setVerifyMode(mode);
        }
      });
    });

    const nodeAuxBtn = document.getElementById("btnVerifyNodeMode");
    if (nodeAuxBtn) {
      nodeAuxBtn.addEventListener("click", () => {
        openNodeLookup();
      });
    }

    document.querySelectorAll("#chainSwitchRow .mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextChain = btn.getAttribute("data-chain");
        const changed = nextChain !== state.chain;
        state.chain = nextChain;
        document.querySelectorAll("#chainSwitchRow .mode-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        if (changed && state.verifyMode === "asset") {
          const inp = document.getElementById("verifyInput");
          if (inp && String(inp.value || "").trim()) {
            void runVerifyLookup(undefined, { skipNetworkFallback: true });
          }
        }
      });
    });

    document.getElementById("btnRunVerify").addEventListener("click", () => runVerifyLookup());
    const verifyInputEl = document.getElementById("verifyInput");
    if (verifyInputEl) {
      verifyInputEl.addEventListener("keydown", (e) => {
        if (e.key === "Enter") runVerifyLookup();
      });
      verifyInputEl.addEventListener("input", syncVerifyClearButton);
    }
    const clearVerifyBtn = document.getElementById("btnClearVerifyInput");
    if (clearVerifyBtn) {
      clearVerifyBtn.addEventListener("click", clearVerifyInput);
    }

    document.querySelectorAll(".btn-quick-audit").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetUrl = btn.getAttribute("data-url");
        setVerifyMode("app");
        switchTab("verify");
        runVerifyLookup(targetUrl);
      });
    });

    document.getElementById("btnTryApi").addEventListener("click", tryLiveApi);
    document.getElementById("btnCopyApi").addEventListener("click", () => {
      const origin = window.location.origin && window.location.origin !== "null"
        ? window.location.origin
        : getApiWorkerOrigin();
      copyText(`${origin}/api/v1/verify/${encodeURIComponent((state.authenticated && state.passport.username) ? state.passport.username : "Pepe08087")}`);
    });
    const copyTrustSnippetBtn = document.getElementById("btnCopyTrustSnippet");
    if (copyTrustSnippetBtn) {
      copyTrustSnippetBtn.addEventListener("click", () => {
        const u = (state.authenticated && state.passport && state.passport.username) ? state.passport.username : "Pepe08087";
        void copyText(buildSignedTrustSnippet(u));
      });
    }
    const copyKeysUrlBtn = document.getElementById("btnCopyKeysUrl");
    if (copyKeysUrlBtn) {
      copyKeysUrlBtn.addEventListener("click", () => {
        void copyText(`${getApiWorkerOrigin()}/.well-known/proofpass-keys.json`);
      });
    }

    const scanBtn = document.getElementById("btnScanConnectApp");
    if (scanBtn) scanBtn.addEventListener("click", runConnectAppScan);
    const copyTokBtn = document.getElementById("btnCopyOwnershipToken");
    if (copyTokBtn) copyTokBtn.addEventListener("click", () => {
      if (state.connectChallenge && state.connectChallenge.verificationToken) {
        copyText(state.connectChallenge.verificationToken);
      }
    });
    const copyMetaBtn = document.getElementById("btnCopyOwnershipMeta");
    if (copyMetaBtn) copyMetaBtn.addEventListener("click", () => {
      if (state.connectChallenge && state.connectChallenge.verificationToken) {
        const metaTag = state.connectChallenge.verificationMetaTag || `<meta name="proofpass-verify" content="${state.connectChallenge.verificationToken}">`;
        copyText(metaTag);
      }
    });
    const verifyOwnBtn = document.getElementById("btnVerifyOwnershipNow");
    if (verifyOwnBtn) verifyOwnBtn.addEventListener("click", verifyDomainOwnershipNow);
    const copyBadgeBtn = document.getElementById("btnCopyBadgeHtml");
    if (copyBadgeBtn) copyBadgeBtn.addEventListener("click", () => {
      if (state.connectVerifiedApp && state.connectVerifiedApp.embedHtml) {
        copyText(badgeMarkup(state.connectVerifiedApp));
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
    syncVerifyClearButton();
    restoreSavedActiveTabIfNoDeepLink();
    await loadServerConfig();
    syncOpenApiSnippets();
    await initPiSdk();
    await restoreSavedSession();

    const params = new URLSearchParams(window.location.search);
    void loadConnectedAppsList();
    const credentialId = params.get("credential");
    const verifyUser = params.get("verify");
    const appDomain = params.get("app");
    const connectDeep = params.get("connect");
    const tabParam = String(params.get("tab") || "").trim().toLowerCase();
    if (credentialId) {
      void openPublicCredential(credentialId);
    } else if (appDomain) {
      openPublicAppVerification(appDomain);
    } else if (connectDeep === "1" || connectDeep === "true") {
      switchTab("ecosystem");
      const connectCard = document.getElementById("connectAppCard");
      if (connectCard && typeof connectCard.scrollIntoView === "function") {
        connectCard.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    } else if (verifyUser) {
      switchTab("verify");
      runVerifyLookup(verifyUser);
    } else if (VALID_TABS.has(tabParam)) {
      switchTab(tabParam);
    }
  }

  boot();
})();
