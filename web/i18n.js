const __PP_HOST = (typeof window !== "undefined" && window.location && window.location.hostname) ? window.location.hostname.toLowerCase() : "";
const __PP_IS_MAINNET = __PP_HOST.includes("mainnet") || __PP_HOST.includes("proofpass5829");
const __PP_NET_LABEL = __PP_IS_MAINNET ? "Mainnet" : "Testnet";
const __PP_CHAIN_LABEL = __PP_IS_MAINNET ? "Pi Mainnet" : "Pi Testnet";
const __PP_FEE_LABEL = __PP_IS_MAINNET ? "0.01 Pi" : "0.1 Test-Pi";
window.PROOFPASS_NET = {
  isMainnet: __PP_IS_MAINNET,
  network: __PP_IS_MAINNET ? "pi-mainnet" : "pi-testnet",
  badge: __PP_NET_LABEL,
  chainLabel: __PP_CHAIN_LABEL,
  feeAmount: __PP_IS_MAINNET ? 0.01 : 0.1,
  feeUnit: __PP_IS_MAINNET ? "Pi" : "Test-Pi",
  feeLabel: __PP_FEE_LABEL
};

window.PROOFPASS_I18N = {
  ar: {
    brandSubtitle: "بوابة التوثيق الشاملة",
    networkBadge: __PP_NET_LABEL,
    tabPassport: "جوازي",
    tabVerify: "فحص",
    tabEcosystem: "النظام البيئي",
    connectPi: "دخول Pi",
    connectedAs: "متصل",
    cardTitle: "جواز الثقة الرقمي",
    verifiedBadge: "✓ رائد موثّق • Verified Pioneer",
    pqBadge: "🛡️ بصمة إثبات · SHA-512",
            apiConnectionError: "تعذّر الاتصال بخادم ProofPass حالياً. تحقق من الشبكة وحاول مجدداً.",
      btnResumeVerification: "متابعة التحقق",
      pendingVerificationBadge: "بانتظار التحقق",
      toastPendingVerification: "دفعتك بانتظار التحقق من الشبكة — اضغط «متابعة التحقق» لإصدار شهادتك.",
      toastPendingNetworkSaved: "انقطع الاتصال مؤقتًا — تم حفظ دفعتك، اضغط «متابعة التحقق» عند عودة الشبكة.",
      toastPaymentCancelled: "أُلغيت هذه الدفعة لدى Pi — يمكنك البدء من جديد.",
    networkUnrecorded: "الشبكة غير مسجّلة",
    unregisteredMsg: "هذا الحساب غير مسجّل في ProofPass",
    attestationUnsigned: "الإفادة غير موقّعة",
    attestationSigned: "إفادة موقّعة · HMAC-SHA512",
    resumingPayment: "جاري استئناف الدفعة المعلّقة...",
    toastAuthRequired: "تعذّر التحقق من جلسة Pi. أعد تسجيل الدخول.",
    guestBadge: "وضع الضيف • Guest Mode",
    guestSignInBtn: "تسجيل الدخول عبر Pi",
    qrLockedCaption: "سجّل الدخول لفتح QR",
    noCredsGuest: "سجّل الدخول بحسابك في Pi لعرض أو توثيق جواز الثقة الخاص بك على البلوكتشين.",
    toastSignInFirst: "سجّل الدخول بحساب Pi أولاً لنسخ رابط جوازك",
    unverifiedBadge: "غير موثّق بعد • Unverified",
    trustScoreLabel: "نقاط الثقة",
    passportIdLabel: "معرّف الجواز",
    qrCaption: "امسح للتحقق الفوري",
    btnVerifyPi: `توثيق الهوية • ${__PP_FEE_LABEL}`,
    btnStampMore: `ختم شهادة إضافية • ${__PP_FEE_LABEL}`,
    btnCopyLink: "نسخ رابط التوثيق",
    credentialsTitle: "الشهادات والأختام الموثّقة",
    noCredentials: "لا توجد أختام بعد. اضغط على زر التوثيق لإصدار أول إثبات موثّق على البلوكتشين.",
    proofHashLabel: "تجزئة الإثبات (SHA-256)",
    verifyHeading: "التحقق العام وإثبات البلوكتشين",
    modePioneer: "رائد Pi",
    modeChain: "معاملة / محفظة",
    modeApp: "فحص تطبيق",
    placeholderPioneer: "أدخل اسم مستخدم Pi",
    placeholderChain: "أدخل TxID (64 حرف) أو عنوان محفظة G...",
    placeholderApp: "أدخل رابط تطبيق Pi مثل livenow2769.pinet.com",
    btnSearch: "فحص الآن",
    chainPi: __PP_CHAIN_LABEL,
    chainStellar: "Stellar",
    blockchainProofTitle: "إثبات البلوكتشين • Pi / Stellar Horizon",
    ledgerLabel: "رقم السجل (Ledger)",
    txHashLabel: "تجزئة المعاملة (Tx Hash)",
    statusLabel: "الحالة",
    statusSuccess: "مؤكدة على السلسلة",
    statusPending: "بانتظار التوثيق",
    btnOpenExplorer: "فتح في Pi Block Explorer ↗",
    notFoundPioneer: "هذا الحساب غير مسجل في ProofPass بعد.",
    appAuditTitle: "نتيجة فحص أمان التطبيق",
    checkHttps: "بروتوكول HTTPS الآمن",
    checkValidation: "ملف التحقق (validation-key.txt)",
    checkPiSdk: "دمج Pi SDK الرسمي",
    ecoHeading: "النظام البيئي المتصل وواجهة المطورين",
    ecoAppsTitle: "التطبيقات المرتبطة بـ ProofPass",
    statVerified: "رواد موثّقون",
    statCreds: "شهادات مصدرة",
    statAudits: "تطبيقات مفحوصة",
    liveNowDesc: "بث مباشر، راديو، غرف صوتية، وشارة رائد موثّق عبر ProofPass",
    luxSwapDesc: "سوق المنتجات الفاخرة على Pi مع فحص موثوقية البائع والمشتري",
    statusConnected: "متصل",
    btnAuditQuick: "فحص أمان",
    apiTitle: "واجهة التحقق المفتوحة (Open REST API)",
    btnTryApi: "تجربة حية",
    btnCopyApi: "نسخ الرابط",
    phase2Title: "المرحلة الثانية · مخطط لها — ML-DSA و Soroban",
    phase2Desc: "المرحلة الثانية (مخطط لها): دمج تواقيع NIST ML-DSA وعقود Soroban الذكية (Rust/WASM) بعد اكتمال الاختبار.",
    toastCopied: "تم النسخ بنجاح",
    toastPreviewMode: `وضع المعاينة الحية — افتح داخل Pi Browser لتفعيل الدفع الفعلي بـ ${__PP_FEE_LABEL}`,
    toastVerifying: `جاري تأكيد معاملة ${__PP_FEE_LABEL} وتسجيل إثبات البلوكتشين...`,
    toastVerifiedOk: "تم توثيق جوازك بنجاح على البلوكتشين!",
    toastError: "تعذر إكمال العملية. حاول مجدداً.",
    loading: "جاري الفحص..."
  },
  en: {
    brandSubtitle: "Universal Verification Gateway",
    networkBadge: __PP_NET_LABEL,
    tabPassport: "Passport",
    tabVerify: "Verify",
    tabEcosystem: "Ecosystem",
    connectPi: "Sign in Pi",
    connectedAs: "Connected",
    cardTitle: "Digital Trust Passport",
    verifiedBadge: "✓ Verified Pioneer",
    pqBadge: "🛡️ Proof Hash · SHA-512",
            apiConnectionError: "Unable to reach the ProofPass API right now. Please check your connection and retry.",
      btnResumeVerification: "Resume Verification",
      pendingVerificationBadge: "Pending Verification",
      toastPendingVerification: "Payment is pending verification — tap \"Resume Verification\" to issue your credential.",
      toastPendingNetworkSaved: "Connection lost — your payment is saved. Tap \"Resume Verification\" when back online.",
      toastPaymentCancelled: "This payment was cancelled on Pi — you can start a new verification.",
    networkUnrecorded: "Network unrecorded",
    unregisteredMsg: "This account is not registered in ProofPass",
    attestationUnsigned: "Unsigned attestation",
    attestationSigned: "Signed attestation · HMAC-SHA512",
    resumingPayment: "Resuming pending Pi payment...",
    toastAuthRequired: "Pi authentication failed or expired. Please sign in again.",
    guestBadge: "Guest Mode",
    guestSignInBtn: "Sign in with Pi",
    qrLockedCaption: "Sign in to unlock QR",
    noCredsGuest: "Sign in with your Pi account to view or verify your on-chain trust passport.",
    toastSignInFirst: "Sign in with Pi first to copy your verification link",
    unverifiedBadge: "Unverified Pioneer",
    trustScoreLabel: "Trust Score",
    passportIdLabel: "Passport ID",
    qrCaption: "Scan to verify",
    btnVerifyPi: `Verify Identity • ${__PP_FEE_LABEL}`,
    btnStampMore: `Stamp Credential • ${__PP_FEE_LABEL}`,
    btnCopyLink: "Copy Verification Link",
    credentialsTitle: "Verified Credentials & Stamps",
    noCredentials: "No stamps yet. Tap Verify Identity to issue your first blockchain-backed proof.",
    proofHashLabel: "Proof Hash (SHA-256)",
    verifyHeading: "Public Lookup & Blockchain Proof",
    modePioneer: "Pi Pioneer",
    modeChain: "Tx / Wallet",
    modeApp: "App Audit",
    placeholderPioneer: "Enter Pi username",
    placeholderChain: "Enter 64-char TxID or G... wallet address",
    placeholderApp: "Enter Pi App URL e.g. livenow2769.pinet.com",
    btnSearch: "Verify Now",
    chainPi: __PP_CHAIN_LABEL,
    chainStellar: "Stellar",
    blockchainProofTitle: "Blockchain Proof • Pi / Stellar Horizon",
    ledgerLabel: "Ledger Number",
    txHashLabel: "Transaction Hash",
    statusLabel: "Status",
    statusSuccess: "Confirmed On-Chain",
    statusPending: "Not Anchored Yet",
    btnOpenExplorer: "Open in Pi Block Explorer ↗",
    notFoundPioneer: "This Pioneer has not registered on ProofPass yet.",
    appAuditTitle: "Pi App Security Audit",
    checkHttps: "HTTPS Encryption",
    checkValidation: "Domain Key (validation-key.txt)",
    checkPiSdk: "Official Pi SDK Detected",
    ecoHeading: "Connected Ecosystem & Developer API",
    ecoAppsTitle: "Connected Pi Ecosystem Apps",
    statVerified: "Verified Pioneers",
    statCreds: "Issued Proofs",
    statAudits: "Audited Apps",
    liveNowDesc: "Live TV, Radio, Rooms & Verified Pioneer badges powered by ProofPass",
    luxSwapDesc: "Luxury marketplace on Pi with verified buyer & seller trust gate",
    statusConnected: "Connected",
    btnAuditQuick: "Audit",
    apiTitle: "Public Verification REST API",
    btnTryApi: "Test Live",
    btnCopyApi: "Copy URL",
    phase2Title: "Phase 2 · Planned — ML-DSA & Soroban",
    phase2Desc: "Phase 2 (Planned): NIST ML-DSA signatures and Soroban Rust/WASM smart contracts — not active yet.",
    toastCopied: "Copied to clipboard",
    toastPreviewMode: `Live preview mode — open inside Pi Browser for real ${__PP_FEE_LABEL} payment`,
    toastVerifying: `Confirming ${__PP_FEE_LABEL} transaction & Horizon ledger proof...`,
    toastVerifiedOk: "Your ProofPass Passport is now verified on-chain!",
    toastError: "Action could not be completed. Please try again.",
    loading: "Checking..."
  }
};

window.applyProofPassConfig = function applyProofPassConfig(cfg) {
  if (!cfg || typeof cfg !== "object") return;
  const isMainnet = Boolean(cfg.isMainnet);
  const feePi = Number(cfg.feePi || (isMainnet ? 0.01 : 0.1));
  const feeUnit = cfg.feeUnit || (isMainnet ? "Pi" : "Test-Pi");
  const feeLabel = cfg.feeLabel || `${feePi} ${feeUnit}`;
  const badge = cfg.badge || (isMainnet ? "Mainnet" : "Testnet");
  const chainLabel = cfg.chainLabel || (isMainnet ? "Pi Mainnet" : "Pi Testnet");

  window.PROOFPASS_NET = {
    isMainnet,
    network: cfg.network || (isMainnet ? "pi-mainnet" : "pi-testnet"),
    badge,
    chainLabel,
    feeAmount: feePi,
    feeUnit,
    feeLabel,
    explorerBase: cfg.explorerBase || (isMainnet ? "https://blockexplorer.minepi.com/mainnet" : "https://blockexplorer.minepi.com/testnet"),
  };

  if (window.PROOFPASS_I18N && window.PROOFPASS_I18N.ar) {
    window.PROOFPASS_I18N.ar.networkBadge = badge;
    window.PROOFPASS_I18N.ar.chainPi = chainLabel;
    window.PROOFPASS_I18N.ar.btnVerifyPi = `توثيق الهوية • ${feeLabel}`;
    window.PROOFPASS_I18N.ar.btnStampMore = `ختم شهادة إضافية • ${feeLabel}`;
    window.PROOFPASS_I18N.ar.toastPreviewMode = `وضع المعاينة الحية — افتح داخل Pi Browser لتفعيل الدفع الفعلي بـ ${feeLabel}`;
    window.PROOFPASS_I18N.ar.toastVerifying = `جاري تأكيد معاملة ${feeLabel} وتسجيل إثبات البلوكتشين...`;
  }
  if (window.PROOFPASS_I18N && window.PROOFPASS_I18N.en) {
    window.PROOFPASS_I18N.en.networkBadge = badge;
    window.PROOFPASS_I18N.en.chainPi = chainLabel;
    window.PROOFPASS_I18N.en.btnVerifyPi = `Verify Identity • ${feeLabel}`;
    window.PROOFPASS_I18N.en.btnStampMore = `Stamp Credential • ${feeLabel}`;
    window.PROOFPASS_I18N.en.toastPreviewMode = `Live preview mode — open inside Pi Browser for real ${feeLabel} payment`;
    window.PROOFPASS_I18N.en.toastVerifying = `Confirming ${feeLabel} transaction & Horizon ledger proof...`;
  }
};
