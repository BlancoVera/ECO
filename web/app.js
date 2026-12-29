(() => {
  const WS_PORT = 8766;
  const MAX_DELTA = 150.0;

  const GUEST_TOKEN_KEY = "eco_guest_token";
  const GUEST_SECRET_KEY = "eco_guest_secret";
  const PROFILES_STORAGE_KEY = "eco_saved_profiles_v2";
  const CALIBRATION_STORAGE_KEY = "eco_calibration_v1";
  const MOUSE_SUBMODE_KEY = "eco_mouse_submode_v1";

  const DEFAULT_CALIBRATION = Object.freeze({
    dpi: 1.6,
    scroll: 1.0,
    accel: true,
    naturalScroll: true,
    haptic: true
  });

  const TRIVIAL_PINS = new Set([
    "000000", "111111", "222222", "333333", "444444",
    "555555", "666666", "777777", "888888", "999999",
    "123456", "654321", "112233", "121212"
  ]);

  const MODE_LABELS = {
    mouse: "MOUSE",
    keyboard: "TECLADO",
    cinema: "CINE"
  };

  const ACCENT_VARIANTS = {
    A: ["Á", "À", "Ä", "Â"],
    E: ["É", "È", "Ë", "Ê"],
    I: ["Í", "Ì", "Ï", "Î"],
    O: ["Ó", "Ò", "Ö", "Ô"],
    U: ["Ú", "Ü", "Ù", "Û"],
    N: ["Ñ"]
  };

  // --- CRIPTOGRAFÍA SHA-256 / HMAC-SHA256 EN JS PURO (COMPATIBLE CON HTTP LAN) ---
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(msgBytes) {
    const bitLen = msgBytes.length * 8;
    const padLen = ((msgBytes.length + 8) >> 6) * 64 + 64;
    const padded = new Uint8Array(padLen);
    padded.set(msgBytes);
    padded[msgBytes.length] = 0x80;

    const view = new DataView(padded.buffer);
    view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(padLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let offset = 0; offset < padLen; offset += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => outView.setUint32(idx * 4, val, false));
    return out;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  }

  function hmacSha256Bytes(keyBytes, msgBytes) {
    let k = keyBytes.length > 64 ? sha256Bytes(keyBytes) : keyBytes;
    const keyBlock = new Uint8Array(64);
    keyBlock.set(k);

    const oPad = new Uint8Array(64);
    const iPad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      oPad[i] = keyBlock[i] ^ 0x5c;
      iPad[i] = keyBlock[i] ^ 0x36;
    }

    const inner = new Uint8Array(64 + msgBytes.length);
    inner.set(iPad);
    inner.set(msgBytes, 64);
    const innerHash = sha256Bytes(inner);

    const outer = new Uint8Array(64 + 32);
    outer.set(oPad);
    outer.set(innerHash, 64);
    return sha256Bytes(outer);
  }

  function hmacSha256Hex(keyStr, msgStr) {
    return bytesToHex(hmacSha256Bytes(textEncoder.encode(keyStr), textEncoder.encode(msgStr)));
  }

  function derivePinVerifierHex(pinStr, saltHex) {
    const saltBytes = textEncoder.encode(saltHex);
    let u = hmacSha256Bytes(textEncoder.encode(pinStr), saltBytes);
    const acc = new Uint8Array(u);
    for (let i = 1; i < 4000; i++) {
      u = hmacSha256Bytes(textEncoder.encode(pinStr), u);
      for (let j = 0; j < 32; j++) acc[j] ^= u[j];
    }
    return bytesToHex(acc);
  }

  function randomHex(byteLen) {
    const arr = new Uint8Array(byteLen);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < byteLen; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return bytesToHex(arr);
  }

  function unmaskDeviceToken(maskedB64, keyMaterial) {
    const b64 = maskedB64.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
    const bin = atob(b64 + pad);
    const maskedBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) maskedBytes[i] = bin.charCodeAt(i);

    const stream = new Uint8Array(maskedBytes.length + 32);
    let written = 0;
    let counter = 0;
    while (written < maskedBytes.length) {
      const block = sha256Bytes(textEncoder.encode(`${keyMaterial}:${counter}`));
      stream.set(block, written);
      written += 32;
      counter += 1;
    }

    const unmasked = new Uint8Array(maskedBytes.length);
    for (let i = 0; i < maskedBytes.length; i++) unmasked[i] = maskedBytes[i] ^ stream[i];
    return textDecoder.decode(unmasked);
  }

  // --- ESTADO GLOBAL ---
  let ws = null;
  let authenticated = false;
  let manualLogout = false;
  let reconnectTimer = null;

  let currentNonce = "";
  let pendingAuthFlow = null;
  let currentAuthSecret = sessionStorage.getItem(GUEST_SECRET_KEY) || "";

  let currentMode = "mouse";
  let currentMouseSub = (() => {
    try { return localStorage.getItem(MOUSE_SUBMODE_KEY) === "nav" ? "nav" : "pure"; }
    catch (_) { return "pure"; }
  })();
  let currentKbLayout = "mobile";
  let kbSymbolsMode = false;
  let kbEmojiMode = false;
  let stickyMods = { Shift: false, Ctrl: false, Alt: false, AltGr: false, Win: false };

  let dragLocked = false;
  let landscapeEnabled = false;
  let forcedCssLandscape = false;
  let cinemaBlackout = false;

  let activeAccountKey = "guest";
  let activeUserName = "Invitado";
  let isPersistentSession = false;
  let sessionExpiresAt = 0;
  let selectedProfileId = null;

  let currentCalibration = { ...DEFAULT_CALIBRATION };

  let moveAccX = 0;
  let moveAccY = 0;
  let scrollAccX = 0;
  let scrollAccY = 0;

  // --- REFERENCIAS DOM ---
  const appEl = document.getElementById("app");
  const modeTabsEl = document.getElementById("modeTabs");
  const modeMouseEl = document.getElementById("mode-mouse");
  const rotateBtn = document.getElementById("rotateBtn");
  const profileBtn = document.getElementById("profileBtn");
  const logoutBtn = document.getElementById("logoutBtn");

  const authView = document.getElementById("authView");
  const authStatus = document.getElementById("authStatus");
  const pinInput = document.getElementById("pinInput");
  const connectGuestBtn = document.getElementById("connectGuestBtn");

  const mouseDragLockBtn = document.getElementById("mouseDragLockBtn");
  const mouseTrackpadEl = document.getElementById("mouseTrackpad");
  const mousePadWatermark = document.getElementById("mousePadWatermark");
  const cinemaArrowsModal = document.getElementById("cinemaArrowsModal");

  const dpiSlider = document.getElementById("dpiSlider");
  const dpiValueLabel = document.getElementById("dpiValueLabel");
  const scrollSlider = document.getElementById("scrollSlider");
  const scrollValueLabel = document.getElementById("scrollValueLabel");
  const accelToggle = document.getElementById("accelToggle");
  const naturalScrollToggle = document.getElementById("naturalScrollToggle");
  const hapticToggle = document.getElementById("hapticToggle");
  const accountSummaryText = document.getElementById("accountSummaryText");

  const connLed = document.getElementById("connLed");
  const connLabel = document.getElementById("connLabel");
  const activeModeBadge = document.getElementById("activeModeBadge");
  const activeUserBadge = document.getElementById("activeUserBadge");
  const sessionTimerEl = document.getElementById("sessionTimer");
  const hostIpLabel = document.getElementById("hostIpLabel");

  // --- CALIBRACIÓN POR PERFIL ---
  function readAllCalibrations() {
    try {
      const raw = localStorage.getItem(CALIBRATION_STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch (_) { return {}; }
  }

  function writeAllCalibrations(map) {
    try { localStorage.setItem(CALIBRATION_STORAGE_KEY, JSON.stringify(map)); } catch (_) {}
  }

  function loadCalibrationForAccount(accountKey) {
    const all = readAllCalibrations();
    const saved = all[accountKey];
    if (saved && typeof saved === "object") {
      currentCalibration = {
        dpi: Math.min(3.2, Math.max(0.6, Number(saved.dpi) || DEFAULT_CALIBRATION.dpi)),
        scroll: Math.min(2.5, Math.max(0.5, Number(saved.scroll) || DEFAULT_CALIBRATION.scroll)),
        accel: typeof saved.accel === "boolean" ? saved.accel : DEFAULT_CALIBRATION.accel,
        naturalScroll: typeof saved.naturalScroll === "boolean" ? saved.naturalScroll : DEFAULT_CALIBRATION.naturalScroll,
        haptic: typeof saved.haptic === "boolean" ? saved.haptic : DEFAULT_CALIBRATION.haptic
      };
    } else {
      currentCalibration = { ...DEFAULT_CALIBRATION };
      all[accountKey] = { ...currentCalibration };
      writeAllCalibrations(all);
    }
    syncCalibrationUI();
  }

  function persistCurrentCalibration() {
    const all = readAllCalibrations();
    all[activeAccountKey] = { ...currentCalibration };
    writeAllCalibrations(all);
  }

  function syncCalibrationUI() {
    dpiSlider.value = currentCalibration.dpi.toFixed(1);
    dpiValueLabel.textContent = `${currentCalibration.dpi.toFixed(1)}x`;
    scrollSlider.value = currentCalibration.scroll.toFixed(1);
    scrollValueLabel.textContent = `${currentCalibration.scroll.toFixed(1)}x`;
    accelToggle.checked = currentCalibration.accel;
    naturalScrollToggle.checked = currentCalibration.naturalScroll;
    hapticToggle.checked = currentCalibration.haptic;
  }

  function updateAccountSummary() {
    accountSummaryText.textContent = isPersistentSession
      ? `Perfil activo: ${activeUserName} (sesión fija · calibración propia).`
      : "Sesión actual: Invitado temporal (calibración de invitado).";
  }

  dpiSlider.addEventListener("input", () => {
    currentCalibration.dpi = Number(dpiSlider.value);
    dpiValueLabel.textContent = `${currentCalibration.dpi.toFixed(1)}x`;
    persistCurrentCalibration();
  });

  scrollSlider.addEventListener("input", () => {
    currentCalibration.scroll = Number(scrollSlider.value);
    scrollValueLabel.textContent = `${currentCalibration.scroll.toFixed(1)}x`;
    persistCurrentCalibration();
  });

  accelToggle.addEventListener("change", () => {
    currentCalibration.accel = accelToggle.checked;
    persistCurrentCalibration();
  });

  naturalScrollToggle.addEventListener("change", () => {
    currentCalibration.naturalScroll = naturalScrollToggle.checked;
    persistCurrentCalibration();
  });

  hapticToggle.addEventListener("change", () => {
    currentCalibration.haptic = hapticToggle.checked;
    persistCurrentCalibration();
    if (currentCalibration.haptic) haptic(12);
  });

  document.getElementById("resetCalibrationBtn").addEventListener("click", () => {
    currentCalibration = { ...DEFAULT_CALIBRATION };
    persistCurrentCalibration();
    syncCalibrationUI();
    haptic(12);
  });

  // --- UTILIDADES ---
  function haptic(ms = 10) {
    if (!currentCalibration.haptic) return;
    if (navigator.vibrate) {
      try { navigator.vibrate(ms); } catch (_) {}
    }
  }

  function clampDelta(v) {
    if (!Number.isFinite(v)) return 0;
    return Math.max(-MAX_DELTA, Math.min(MAX_DELTA, v));
  }

  function getSavedGuestToken() {
    try { return sessionStorage.getItem(GUEST_TOKEN_KEY); } catch (_) { return null; }
  }

  function setSavedGuestSession(tok, secret = "") {
    try {
      if (tok) {
        sessionStorage.setItem(GUEST_TOKEN_KEY, tok);
        if (secret) sessionStorage.setItem(GUEST_SECRET_KEY, secret);
      } else {
        sessionStorage.removeItem(GUEST_TOKEN_KEY);
        sessionStorage.removeItem(GUEST_SECRET_KEY);
      }
    } catch (_) {}
  }

  function loadProfiles() {
    try {
      const raw = localStorage.getItem(PROFILES_STORAGE_KEY);
      const list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list : [];
    } catch (_) { return []; }
  }

  function saveProfiles(list) {
    try { localStorage.setItem(PROFILES_STORAGE_KEY, JSON.stringify(list)); } catch (_) {}
  }

  function formatDurationShort(sec) {
    if (sec <= 0) return "00:00";
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = Math.floor(sec % 60);
    if (h > 0) return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  function sendRaw(obj) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify(obj));
  }

  function sendCommand(obj) {
    if (!authenticated) return;
    sendRaw(obj);
  }

  function closeCinemaArrowsModal() {
    if (cinemaArrowsModal) cinemaArrowsModal.style.display = "none";
  }

  function setDragLock(enabled, emitEvent = true) {
    if (dragLocked === enabled) return;
    dragLocked = enabled;
    mouseDragLockBtn.classList.toggle("active", enabled);
    mouseDragLockBtn.setAttribute("aria-pressed", String(enabled));
    mouseDragLockBtn.textContent = enabled ? "Soltar ●" : "Arrastrar";
    mouseTrackpadEl.classList.toggle("is-dragging", enabled);
    mousePadWatermark.innerHTML = enabled
      ? "ARRASTRANDO<br><small>Desliza para mover · Toca Soltar o Clic Izq para liberar</small>"
      : "TOUCHPAD<br><small>1 dedo: izq · 2 dedos: der / scroll · 3 dedos: ●<br>Doble tap + deslizar: arrastrar</small>";
    if (emitEvent) {
      sendCommand({ type: "click", button: "left", action: enabled ? "down" : "up" });
    }
  }

  mouseDragLockBtn.addEventListener("click", () => {
    if (!authenticated) return;
    haptic(12);
    setDragLock(!dragLocked, true);
  });

  // --- GESTIÓN DE SESIÓN, MODOS Y SUBMODOS ---
  function effectiveBackendMode() {
    if (currentMode === "mouse") return currentMouseSub === "nav" ? "nav" : "mouse";
    return currentMode;
  }

  function updateModeVisualState() {
    const eff = effectiveBackendMode();
    document.body.classList.remove("mode-mouse", "mode-nav", "mode-keyboard", "mode-cinema");
    document.body.classList.add(`mode-${eff}`);

    if (currentMode === "mouse") {
      activeModeBadge.textContent = currentMouseSub === "nav" ? "MOUSE + NAV" : "MOUSE";
    } else if (currentMode === "keyboard") {
      activeModeBadge.textContent = `${MODE_LABELS.keyboard} · ${currentKbLayout.toUpperCase()}`;
    } else {
      activeModeBadge.textContent = MODE_LABELS[currentMode] || "MOUSE";
    }
  }

  function setMouseSubmode(sub, notifyServer = true) {
    currentMouseSub = sub === "nav" ? "nav" : "pure";
    try { localStorage.setItem(MOUSE_SUBMODE_KEY, currentMouseSub); } catch (_) {}

    modeMouseEl.classList.toggle("sub-pure", currentMouseSub === "pure");
    modeMouseEl.classList.toggle("sub-nav", currentMouseSub === "nav");

    document.querySelectorAll("[data-mouse-sub]").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.mouseSub === currentMouseSub);
    });

    if (currentMouseSub === "pure") setMouseDrawerOpen(false);
    updateModeVisualState();
    if (notifyServer && authenticated && currentMode === "mouse") {
      sendCommand({ type: "set_mode", mode: effectiveBackendMode() });
    }
  }

  document.querySelectorAll("[data-mouse-sub]").forEach(btn => {
    btn.addEventListener("click", () => {
      haptic(8);
      setMouseSubmode(btn.dataset.mouseSub, true);
    });
  });

  function setAuthenticatedUI(isAuth, userName = "Invitado", persistent = false, ttl = 0, accountKey = null) {
    authenticated = isAuth;
    activeUserName = userName;
    isPersistentSession = Boolean(persistent);

    if (isAuth && accountKey) activeAccountKey = accountKey;
    else if (!isAuth) activeAccountKey = "guest";

    loadCalibrationForAccount(activeAccountKey);
    updateAccountSummary();

    appEl.classList.toggle("is-authenticated", isAuth);
    authView.style.display = isAuth ? "none" : "flex";
    modeTabsEl.style.display = isAuth ? "flex" : "none";
    profileBtn.style.display = isAuth ? "inline-flex" : "none";
    logoutBtn.style.display = isAuth ? "inline-flex" : "none";

    activeUserBadge.textContent = userName;
    connLed.className = "status-led " + (isAuth ? "online" : "offline");
    connLabel.textContent = isAuth ? "Conectado" : "Desconectado";

    if (isAuth) {
      if (isPersistentSession) {
        sessionExpiresAt = 0;
        sessionTimerEl.textContent = "FIJA";
      } else {
        sessionExpiresAt = Date.now() + (ttl || 7200) * 1000;
      }
      setMouseSubmode(currentMouseSub, false);
      switchMode(currentMode);
    } else {
      sessionExpiresAt = 0;
      sessionTimerEl.textContent = "--:--";
      setDragLock(false, false);
      document.querySelectorAll(".mode-view").forEach(el => { el.style.display = "none"; });
      closeCinemaArrowsModal();
      setBlackout(false);
    }
  }

  function switchMode(mode) {
    if (!MODE_LABELS[mode]) return;
    if (mode !== "mouse" && dragLocked) setDragLock(false, true);
    currentMode = mode;

    if (mode !== "cinema") {
      closeCinemaArrowsModal();
      if (cinemaBlackout) setBlackout(false);
    }

    document.querySelectorAll(".mode-tab").forEach(tab => {
      tab.classList.toggle("active", tab.dataset.mode === mode);
    });

    document.querySelectorAll(".mode-view").forEach(view => {
      view.style.display = "none";
    });

    const target = document.getElementById(`mode-${mode}`);
    if (target) {
      target.style.display = mode === "keyboard" ? "flex" : "block";
    }

    updateModeVisualState();
    sendCommand({ type: "set_mode", mode: effectiveBackendMode() });
  }

  function setBlackout(enabled) {
    cinemaBlackout = enabled;
    document.body.classList.toggle("cinema-blackout", enabled);
    const btn = document.getElementById("blackoutToggleBtn");
    if (btn) {
      btn.setAttribute("aria-pressed", String(enabled));
      btn.classList.toggle("accent-outline", enabled);
    }
  }

  // --- ROTACIÓN HORIZONTAL ---
  async function toggleHorizontalMode() {
    haptic(12);
    closeCinemaArrowsModal();
    landscapeEnabled = !landscapeEnabled;
    rotateBtn.classList.toggle("active", landscapeEnabled);
    rotateBtn.setAttribute("aria-pressed", String(landscapeEnabled));

    if (landscapeEnabled) {
      let nativeLocked = false;
      try {
        if (document.documentElement.requestFullscreen && !document.fullscreenElement) {
          await document.documentElement.requestFullscreen();
        }
        if (screen.orientation && screen.orientation.lock) {
          await screen.orientation.lock("landscape");
          nativeLocked = true;
        }
      } catch (_) { nativeLocked = false; }

      forcedCssLandscape = !nativeLocked;
      appEl.classList.toggle("forced-landscape", forcedCssLandscape);
      appEl.classList.add("is-landscape");
      if (currentKbLayout === "mobile") setKeyboardLayout("compact60");
    } else {
      forcedCssLandscape = false;
      appEl.classList.remove("forced-landscape", "is-landscape");
      try {
        if (screen.orientation && screen.orientation.unlock) screen.orientation.unlock();
        if (document.fullscreenElement && document.exitFullscreen) await document.exitFullscreen();
      } catch (_) {}
      if (currentKbLayout !== "mobile") setKeyboardLayout("mobile");
    }
  }

  rotateBtn.addEventListener("click", toggleHorizontalMode);

  // --- WEBSOCKET + CHALLENGE-RESPONSE HMAC ---
  function executePendingAuth() {
    if (!pendingAuthFlow || !currentNonce) return;

    if (pendingAuthFlow.kind === "guest_pin") {
      currentAuthSecret = pendingAuthFlow.pin;
      sendRaw({ type: "auth", proof: hmacSha256Hex(pendingAuthFlow.pin, currentNonce) });
      return;
    }
    if (pendingAuthFlow.kind === "guest_resume") {
      sendRaw({ type: "auth_resume", proof: hmacSha256Hex(pendingAuthFlow.token, currentNonce) });
      return;
    }
    if (pendingAuthFlow.kind === "profile_token") {
      const proof = hmacSha256Hex(pendingAuthFlow.deviceToken, currentNonce);
      currentAuthSecret = proof;
      sendRaw({ type: "auth_profile", profile_id: pendingAuthFlow.profileId, proof });
      return;
    }
    if (pendingAuthFlow.kind === "profile_pin") {
      sendRaw({ type: "get_profile_challenge", profile_id: pendingAuthFlow.profileId });
    }
  }

  function openSocket(flow) {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try { ws.close(); } catch (_) {}
    }

    pendingAuthFlow = flow;
    manualLogout = false;
    authStatus.textContent = "Conectando con ECO (firma HMAC de acceso, WS LAN sin TLS)...";
    ws = new WebSocket(`ws://${location.hostname}:${WS_PORT}`);

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);

        if (msg.status === "challenge" && typeof msg.nonce === "string") {
          currentNonce = msg.nonce;
          executePendingAuth();
          return;
        }

        if (msg.status === "profile_challenge" && pendingAuthFlow && pendingAuthFlow.kind === "profile_pin") {
          currentNonce = msg.nonce;
          const verifier = derivePinVerifierHex(pendingAuthFlow.personalPin, msg.salt);
          const proof = hmacSha256Hex(verifier, msg.nonce);
          currentAuthSecret = proof;
          sendRaw({ type: "auth_profile", profile_id: pendingAuthFlow.profileId, proof });
          return;
        }

        if (msg.status === "ok") {
          let resolvedAccountKey = activeAccountKey;
          if (pendingAuthFlow && (pendingAuthFlow.kind === "guest_pin" || pendingAuthFlow.kind === "guest_resume")) {
            resolvedAccountKey = "guest";
          } else if (pendingAuthFlow && pendingAuthFlow.profileId) {
            resolvedAccountKey = pendingAuthFlow.profileId;
          }

          if (msg.token) setSavedGuestSession(msg.token, currentAuthSecret);

          if (msg.enrolled_profile) {
            const profRecord = {
              id: msg.enrolled_profile.id,
              name: msg.enrolled_profile.name,
              authMode: msg.enrolled_profile.authMode
            };
            if (msg.enrolled_profile.maskedDeviceToken && currentAuthSecret && currentNonce) {
              profRecord.deviceToken = unmaskDeviceToken(
                msg.enrolled_profile.maskedDeviceToken,
                `${currentAuthSecret}:${currentNonce}`
              );
            }
            const profiles = loadProfiles().filter(p => p.id !== profRecord.id);
            profiles.push(profRecord);
            saveProfiles(profiles);
            renderSavedProfiles();

            const allCal = readAllCalibrations();
            if (!allCal[profRecord.id]) {
              allCal[profRecord.id] = { ...currentCalibration };
              writeAllCalibrations(allCal);
            }
            resolvedAccountKey = profRecord.id;
            setSavedGuestSession(null);
            document.getElementById("newProfileName").value = "";
            document.getElementById("newProfilePin").value = "";
            document.getElementById("profileModalMsg").textContent = "Perfil vinculado y guardado.";
          }

          pinInput.value = "";
          const profilePinInput = document.getElementById("profilePinInput");
          if (profilePinInput) profilePinInput.value = "";

          setAuthenticatedUI(true, msg.user || activeUserName, Boolean(msg.persistent), msg.ttl || 0, resolvedAccountKey);
          return;
        }

        if (msg.status === "expired" || msg.status === "logged_out") {
          manualLogout = true;
          setSavedGuestSession(null);
          setAuthenticatedUI(false);
          authStatus.textContent = msg.message || "Sesión finalizada.";
          return;
        }

        if (pendingAuthFlow && pendingAuthFlow.kind === "guest_resume") setSavedGuestSession(null);
        const modalOpen = profileModal && profileModal.style.display === "flex";
        if (modalOpen) {
          document.getElementById("profileModalMsg").textContent = msg.message || "Error al guardar perfil.";
        } else {
          authStatus.textContent = msg.message || "Acceso denegado.";
        }
      } catch (_) {
        authStatus.textContent = "Respuesta inválida del servidor.";
      }
    };

    ws.onclose = () => {
      const wasAuth = authenticated;
      authenticated = false;
      moveAccX = moveAccY = scrollAccX = scrollAccY = 0;
      setDragLock(false, false);
      connLed.className = "status-led offline";

      const guestTok = getSavedGuestToken();
      if (!manualLogout && guestTok) {
        connLabel.textContent = "Reconectando...";
        if (reconnectTimer === null) {
          reconnectTimer = setTimeout(() => {
            reconnectTimer = null;
            openSocket({ kind: "guest_resume", token: guestTok });
          }, 1500);
        }
      } else {
        connLabel.textContent = "Desconectado";
        if (wasAuth) {
          setAuthenticatedUI(false);
          authStatus.textContent = "Conexión cerrada con el PC.";
        }
      }
    };

    ws.onerror = () => {
      authStatus.textContent = "No se pudo conectar con ECO en la red Wi-Fi.";
    };
  }

  function submitGuestPin() {
    const pin = pinInput.value.trim();
    if (!/^\d{6}$/.test(pin)) {
      authStatus.textContent = "Ingresa el PIN numérico de 6 dígitos visible en tu PC.";
      return;
    }
    haptic(12);
    openSocket({ kind: "guest_pin", pin });
  }

  connectGuestBtn.addEventListener("click", submitGuestPin);
  pinInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); submitGuestPin(); }
  });

  logoutBtn.addEventListener("click", () => {
    haptic(15);
    if (dragLocked) setDragLock(false, true);
    manualLogout = true;
    if (reconnectTimer !== null) { clearTimeout(reconnectTimer); reconnectTimer = null; }
    if (ws && ws.readyState === WebSocket.OPEN) {
      sendRaw({ type: "logout" });
      ws.close();
    }
    setSavedGuestSession(null);
    setAuthenticatedUI(false);
    authStatus.textContent = "Sesión cerrada por el usuario.";
  });

  // Liberación preventiva si la app pasa a segundo plano en el celular
  function releaseIfHidden() {
    if (authenticated && dragLocked) setDragLock(false, true);
    if (authenticated) sendCommand({ type: "release_all" });
  }
  document.addEventListener("visibilitychange", () => { if (document.hidden) releaseIfHidden(); });
  window.addEventListener("pagehide", releaseIfHidden);

  // --- PERFILES Y CALIBRACIÓN ---
  function renderSavedProfiles() {
    const list = loadProfiles();
    document.getElementById("savedProfilesCount").textContent = String(list.length);
    const container = document.getElementById("profilesList");
    const pinBox = document.getElementById("profilePinBox");
    pinBox.style.display = "none";
    container.innerHTML = "";

    if (list.length === 0) {
      container.innerHTML = `<p class="helper-text">Aún no hay perfiles guardados en este celular. Entra primero como <strong>Invitado</strong> con el PIN del PC y pulsa <strong>👤</strong> arriba para crear uno.</p>`;
      return;
    }

    list.forEach(prof => {
      const item = document.createElement("div");
      item.className = "profile-item";
      item.innerHTML = `
        <div class="profile-item-info">
          <span class="profile-item-name"></span>
          <span class="profile-item-meta">${prof.authMode === "personal_pin" ? "PIN personal" : "Acceso directo (1 toque)"}</span>
        </div>
        <div style="display:flex; gap:6px;">
          <button type="button" class="keycap primary mini">Entrar</button>
          <button type="button" class="keycap mod mini" title="Eliminar de este teléfono">✕</button>
        </div>
      `;
      item.querySelector(".profile-item-name").textContent = prof.name;
      const [enterBtn, delBtn] = item.querySelectorAll("button");

      enterBtn.addEventListener("click", () => {
        haptic(10);
        if (prof.authMode === "personal_pin") {
          selectedProfileId = prof.id;
          document.getElementById("selectedProfilePrompt").textContent = `PIN personal de ${prof.name}:`;
          pinBox.style.display = "block";
          document.getElementById("profilePinInput").focus();
        } else {
          openSocket({ kind: "profile_token", profileId: prof.id, deviceToken: prof.deviceToken || "" });
        }
      });

      delBtn.addEventListener("click", () => {
        const updated = loadProfiles().filter(p => p.id !== prof.id);
        saveProfiles(updated);
        const allCal = readAllCalibrations();
        delete allCal[prof.id];
        writeAllCalibrations(allCal);
        renderSavedProfiles();
      });

      container.appendChild(item);
    });
  }

  function submitProfilePin() {
    const pin = document.getElementById("profilePinInput").value.trim();
    const prof = loadProfiles().find(p => p.id === selectedProfileId);
    if (!prof || !/^\d{6}$/.test(pin)) {
      authStatus.textContent = "Recuerda que tu PIN personal debe tener exactamente 6 dígitos.";
      return;
    }
    openSocket({ kind: "profile_pin", profileId: prof.id, personalPin: pin });
  }

  document.getElementById("connectProfilePinBtn").addEventListener("click", submitProfilePin);
  document.getElementById("profilePinInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); submitProfilePin(); }
  });

  document.querySelectorAll(".auth-tab").forEach(tab => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".auth-tab").forEach(t => t.classList.remove("active"));
      tab.classList.add("active");
      const target = tab.dataset.authTab;
      document.getElementById("authGuestPane").style.display = target === "guest" ? "block" : "none";
      document.getElementById("authProfilesPane").style.display = target === "profiles" ? "block" : "none";
      if (target === "profiles") renderSavedProfiles();
    });
  });

  const profileModal = document.getElementById("profileModal");

  function switchSettingsTab(tabName) {
    document.querySelectorAll(".settings-tab").forEach(t => {
      t.classList.toggle("active", t.dataset.settingsTab === tabName);
    });
    document.getElementById("settingsCalibrationPane").style.display = tabName === "calibration" ? "flex" : "none";
    document.getElementById("settingsAccountPane").style.display = tabName === "account" ? "flex" : "none";
  }

  document.querySelectorAll(".settings-tab").forEach(tab => {
    tab.addEventListener("click", () => { haptic(8); switchSettingsTab(tab.dataset.settingsTab); });
  });

  profileBtn.addEventListener("click", () => {
    haptic(8);
    updateAccountSummary();
    syncCalibrationUI();
    document.getElementById("profileModalMsg").textContent = "";
    switchSettingsTab("calibration");
    profileModal.style.display = "flex";
  });

  document.getElementById("closeProfileModal").addEventListener("click", () => {
    profileModal.style.display = "none";
  });

  document.querySelectorAll('input[name="profileAuthMode"]').forEach(radio => {
    radio.addEventListener("change", () => {
      document.getElementById("newProfilePin").style.display =
        (radio.value === "personal_pin" && radio.checked) ? "block" : "none";
      document.getElementById("profileModalMsg").textContent = "";
    });
  });

  document.getElementById("saveProfileBtn").addEventListener("click", () => {
    const msgEl = document.getElementById("profileModalMsg");
    const nameInput = document.getElementById("newProfileName");
    const pinInputEl = document.getElementById("newProfilePin");
    const rawName = nameInput.value.trim();

    if (!rawName) { msgEl.textContent = "Primero escribe un nombre para tu perfil (ej. Branco)."; nameInput.focus(); return; }
    if (!/^[a-zA-Z0-9áéíóúÁÉÍÓÚñÑ _-]{2,20}$/.test(rawName)) {
      msgEl.textContent = "El nombre debe tener entre 2 y 20 letras o números.";
      nameInput.focus();
      return;
    }

    const modeRadio = document.querySelector('input[name="profileAuthMode"]:checked');
    const authMode = modeRadio ? modeRadio.value : "device_token";
    const personalPin = pinInputEl.value.trim();

    if (authMode === "personal_pin") {
      if (!/^\d{6}$/.test(personalPin)) {
        msgEl.textContent = "Tu PIN personal debe tener exactamente 6 dígitos.";
        pinInputEl.focus();
        return;
      }
      if (TRIVIAL_PINS.has(personalPin)) {
        msgEl.textContent = "Por seguridad, no se permiten PIN genéricos o repetidos. Elige otro.";
        pinInputEl.focus();
        return;
      }
      const saltHex = randomHex(16);
      sendCommand({
        type: "enroll_profile",
        name: rawName,
        auth_mode: "personal_pin",
        salt_hex: saltHex,
        pin_verifier: derivePinVerifierHex(personalPin, saltHex)
      });
    } else {
      sendCommand({ type: "enroll_profile", name: rawName, auth_mode: "device_token" });
    }
    msgEl.textContent = "Vinculando perfil en Windows...";
  });

  // --- TRACKPAD (ACELERACIÓN, DOBLE-TAP-DRAG, SCROLL 2 DEDOS, TAP 1/2/3 DEDOS) ---
  function bindTrackpad(el, opts = {}) {
    const enableDragGesture = opts.drag !== false;
    let lastX = null;
    let lastY = null;
    let lastMidX = null;
    let lastMidY = null;
    let moved = false;
    let twoFingerScrolled = false;
    let startTime = 0;
    let lastTapEndTime = 0;
    let awaitingSecondTap = false;
    let tapDragActive = false;
    let tapDragTimer = null;
    let maxFingers = 0;

    function beginTapDrag() {
      if (tapDragActive || dragLocked) return;
      tapDragActive = true;
      awaitingSecondTap = false;
      clearTimeout(tapDragTimer);
      tapDragTimer = null;
      el.classList.add("is-dragging");
      haptic(14);
      sendCommand({ type: "click", button: "left", action: "down" });
    }

    function endTapDrag() {
      if (!tapDragActive) return;
      tapDragActive = false;
      if (!dragLocked) {
        el.classList.remove("is-dragging");
        sendCommand({ type: "click", button: "left", action: "up" });
      }
    }

    el.addEventListener("touchstart", (e) => {
      if (!authenticated) return;
      e.preventDefault();
      el.classList.add("is-touching");
      maxFingers = Math.max(maxFingers, e.touches.length);

      if (e.touches.length === 1) {
        lastX = e.touches[0].clientX;
        lastY = e.touches[0].clientY;
        lastMidX = lastMidY = null;
        moved = false;
        twoFingerScrolled = false;
        startTime = performance.now();

        if (enableDragGesture && !dragLocked && maxFingers === 1 && (startTime - lastTapEndTime) <= 270) {
          awaitingSecondTap = true;
          clearTimeout(tapDragTimer);
          tapDragTimer = setTimeout(() => {
            if (awaitingSecondTap && !twoFingerScrolled && lastX !== null) beginTapDrag();
          }, 210);
        } else {
          awaitingSecondTap = false;
        }
      } else if (e.touches.length === 2) {
        awaitingSecondTap = false;
        clearTimeout(tapDragTimer);
        tapDragTimer = null;
        endTapDrag();
        lastMidX = (e.touches[0].clientX + e.touches[1].clientX) / 2;
        lastMidY = (e.touches[0].clientY + e.touches[1].clientY) / 2;
        lastX = lastY = null;
      } else {
        awaitingSecondTap = false;
        clearTimeout(tapDragTimer);
        tapDragTimer = null;
        endTapDrag();
      }
    }, { passive: false });

    el.addEventListener("touchmove", (e) => {
      if (!authenticated) return;
      e.preventDefault();

      if (e.touches.length === 2) {
        const mx = (e.touches[0].clientX + e.touches[1].clientX) / 2;
        const my = (e.touches[0].clientY + e.touches[1].clientY) / 2;
        if (lastMidX === null) { lastMidX = mx; lastMidY = my; return; }

        const rawDx = mx - lastMidX;
        const rawDy = my - lastMidY;
        lastMidX = mx;
        lastMidY = my;

        const lx = forcedCssLandscape ? rawDy : rawDx;
        const ly = forcedCssLandscape ? -rawDx : rawDy;

        if (Math.abs(lx) > 0.4 || Math.abs(ly) > 0.4) {
          twoFingerScrolled = true;
          moved = true;
          const mult = currentCalibration.scroll * 1.15;
          if (currentCalibration.naturalScroll) {
            scrollAccY += ly * mult;
            scrollAccX += -lx * mult;
          } else {
            scrollAccY += -ly * mult;
            scrollAccX += lx * mult;
          }
        }
        return;
      }

      if (e.touches.length !== 1 || lastX === null) return;
      const t = e.touches[0];
      const rawDx = t.clientX - lastX;
      const rawDy = t.clientY - lastY;
      lastX = t.clientX;
      lastY = t.clientY;

      const lx = forcedCssLandscape ? rawDy : rawDx;
      const ly = forcedCssLandscape ? -rawDx : rawDy;
      const dist = Math.hypot(lx, ly);

      if (awaitingSecondTap && !tapDragActive && dist > 1.8) {
        beginTapDrag();
      }
      if (dist > 0.6) moved = true;

      let sens = currentCalibration.dpi;
      if (currentCalibration.accel) {
        const accelFactor = dist < 2.5
          ? 0.72
          : Math.min(1.9, 0.85 + Math.pow(dist - 2.5, 0.55) * 0.22);
        sens *= accelFactor;
      }

      moveAccX += lx * sens;
      moveAccY += ly * sens;
    }, { passive: false });

    const endHandler = (e) => {
      if (!authenticated) return;
      e.preventDefault();

      if (e.touches.length === 1) {
        lastX = e.touches[0].clientX;
        lastY = e.touches[0].clientY;
        lastMidX = lastMidY = null;
        return;
      }
      if (e.touches.length > 0) return;

      el.classList.remove("is-touching");
      clearTimeout(tapDragTimer);
      tapDragTimer = null;

      if (tapDragActive) {
        endTapDrag();
        lastTapEndTime = 0;
      } else if (!moved && !twoFingerScrolled && (performance.now() - startTime) < 250) {
        if (maxFingers >= 3) {
          haptic(12);
          sendCommand({ type: "click", button: "middle", action: "click" });
          lastTapEndTime = 0;
        } else if (maxFingers === 2) {
          haptic(10);
          sendCommand({ type: "click", button: "right", action: "click" });
          lastTapEndTime = 0;
        } else if (dragLocked) {
          haptic(10);
          setDragLock(false, true);
          lastTapEndTime = 0;
        } else {
          haptic(8);
          sendCommand({ type: "click", button: "left", action: "click" });
          lastTapEndTime = performance.now();
        }
      } else {
        lastTapEndTime = 0;
      }

      awaitingSecondTap = false;
      lastX = lastY = lastMidX = lastMidY = null;
      moved = false;
      twoFingerScrolled = false;
      maxFingers = 0;
    };

    el.addEventListener("touchend", endHandler, { passive: false });
    el.addEventListener("touchcancel", endHandler, { passive: false });
  }

  function bindScrollpad(el) {
    let lastCoord = null;

    el.addEventListener("touchstart", (e) => {
      if (!authenticated || e.touches.length !== 1) return;
      e.preventDefault();
      el.classList.add("is-touching");
      lastCoord = forcedCssLandscape ? e.touches[0].clientX : e.touches[0].clientY;
    }, { passive: false });

    el.addEventListener("touchmove", (e) => {
      if (!authenticated || e.touches.length !== 1 || lastCoord === null) return;
      e.preventDefault();
      const curr = forcedCssLandscape ? e.touches[0].clientX : e.touches[0].clientY;
      let delta = forcedCssLandscape ? (curr - lastCoord) : (lastCoord - curr);
      if (currentCalibration.naturalScroll) delta = -delta;
      lastCoord = curr;
      scrollAccY += delta * currentCalibration.scroll * 1.35;
    }, { passive: false });

    const stopScroll = (e) => {
      if (!authenticated) return;
      e.preventDefault();
      el.classList.remove("is-touching");
      lastCoord = null;
    };
    el.addEventListener("touchend", stopScroll, { passive: false });
    el.addEventListener("touchcancel", stopScroll, { passive: false });
  }

  bindTrackpad(mouseTrackpadEl, { drag: true });
  bindTrackpad(document.getElementById("kbMiniTrackpad"), { drag: true });
  bindTrackpad(document.getElementById("cinemaTrackpad"), { drag: false });
  bindScrollpad(document.getElementById("mouseScrollpad"));

  setInterval(() => {
    if (!authenticated) {
      moveAccX = moveAccY = scrollAccX = scrollAccY = 0;
      return;
    }
    if (Math.abs(moveAccX) >= 0.5 || Math.abs(moveAccY) >= 0.5) {
      const dx = clampDelta(moveAccX);
      const dy = clampDelta(moveAccY);
      moveAccX -= dx;
      moveAccY -= dy;
      sendCommand({ type: "move", dx, dy });
    }
    if (Math.abs(scrollAccY) >= 0.5 || Math.abs(scrollAccX) >= 1.2) {
      const dy = clampDelta(scrollAccY);
      const dx = Math.abs(scrollAccX) >= 1.2 ? clampDelta(scrollAccX) : 0;
      scrollAccY -= dy;
      scrollAccX -= dx;
      sendCommand({ type: "scroll", dx, dy });
    }
  }, 16);

  // --- BOTONES MOUSE, NAV, TECLADO Y CINE ---
  function bindClickBtn(id, button) {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("click", () => {
      haptic(10);
      if (button === "left" && dragLocked) {
        setDragLock(false, true);
        return;
      }
      sendCommand({ type: "click", button, action: "click" });
    });
  }

  bindClickBtn("mouseLeftBtn", "left");
  bindClickBtn("mouseMiddleBtn", "middle");
  bindClickBtn("mouseRightBtn", "right");
  bindClickBtn("kbMiniLeftBtn", "left");
  bindClickBtn("kbMiniRightBtn", "right");
  bindClickBtn("cinemaLeftBtn", "left");

  document.getElementById("cinemaRightBtn").addEventListener("click", () => {
    haptic(10);
    sendCommand({ type: "key", code: "Escape" });
  });

  document.getElementById("cinemaArrowsOpenBtn").addEventListener("click", () => {
    haptic(10);
    cinemaArrowsModal.style.display = "flex";
  });

  document.getElementById("closeCinemaArrowsModal").addEventListener("click", () => {
    haptic(8);
    closeCinemaArrowsModal();
  });

  cinemaArrowsModal.addEventListener("click", (e) => {
    if (e.target === cinemaArrowsModal) closeCinemaArrowsModal();
  });

  const mouseTextInput = document.getElementById("mouseTextInput");
  const mouseClearLocalBtn = document.getElementById("mouseClearLocalBtn");

  function syncClearBtnVisibility() {
    mouseClearLocalBtn.style.display = mouseTextInput.value.length > 0 ? "inline-flex" : "none";
  }

  mouseTextInput.addEventListener("input", syncClearBtnVisibility);
  mouseClearLocalBtn.addEventListener("click", () => {
    mouseTextInput.value = "";
    syncClearBtnVisibility();
    mouseTextInput.focus();
  });

  function sendQuickText(submit) {
    const val = mouseTextInput.value;
    if (!val || !val.trim()) return;
    haptic(10);
    sendCommand({ type: "text", content: val.slice(0, 500), submit });
    mouseTextInput.value = "";
    syncClearBtnVisibility();
  }

  document.getElementById("mouseWriteBtn").addEventListener("click", () => sendQuickText(false));
  document.getElementById("mouseGoBtn").addEventListener("click", () => sendQuickText(true));

  const mouseBackspaceBtn = document.getElementById("mouseBackspaceBtn");
  let bsHoldTimer = null;
  let bsRepeatTimer = null;

  function fireRemoteBackspace() {
    haptic(8);
    sendCommand({ type: "key", code: "Backspace" });
  }

  function stopBackspaceRepeat() {
    if (bsHoldTimer !== null) { clearTimeout(bsHoldTimer); bsHoldTimer = null; }
    if (bsRepeatTimer !== null) { clearInterval(bsRepeatTimer); bsRepeatTimer = null; }
    mouseBackspaceBtn.classList.remove("pressed");
  }

  mouseBackspaceBtn.addEventListener("pointerdown", (e) => {
    if (!authenticated) return;
    e.preventDefault();
    mouseBackspaceBtn.classList.add("pressed");
    fireRemoteBackspace();
    bsHoldTimer = setTimeout(() => { bsRepeatTimer = setInterval(fireRemoteBackspace, 75); }, 380);
  });
  ["pointerup", "pointerleave", "pointercancel"].forEach(evt => {
    mouseBackspaceBtn.addEventListener(evt, stopBackspaceRepeat);
  });

  const mouseDrawer = document.getElementById("mouseDrawer");
  const mouseDrawerToggle = document.getElementById("mouseDrawerToggle");
  const mouseDrawerToggleLandscape = document.getElementById("mouseDrawerToggleLandscape");

  function setMouseDrawerOpen(isOpen) {
    mouseDrawer.classList.toggle("open", isOpen);
    mouseDrawer.setAttribute("aria-hidden", String(!isOpen));
    if (mouseDrawerToggle) mouseDrawerToggle.setAttribute("aria-expanded", String(isOpen));
    if (mouseDrawerToggleLandscape) mouseDrawerToggleLandscape.setAttribute("aria-expanded", String(isOpen));
  }

  [mouseDrawerToggle, mouseDrawerToggleLandscape].forEach(btn => {
    if (!btn) return;
    btn.addEventListener("click", () => {
      haptic(8);
      setMouseDrawerOpen(!mouseDrawer.classList.contains("open"));
    });
  });

  document.getElementById("mouseDrawerClose").addEventListener("click", () => setMouseDrawerOpen(false));

  const kbMiniDrawer = document.getElementById("kbMiniPadDrawer");
  const kbMiniPadToggle = document.getElementById("kbMiniPadToggle");
  kbMiniPadToggle.addEventListener("click", () => {
    haptic(8);
    const isOpen = !kbMiniDrawer.classList.contains("open");
    kbMiniDrawer.classList.toggle("open", isOpen);
    kbMiniDrawer.setAttribute("aria-hidden", String(!isOpen));
    kbMiniPadToggle.setAttribute("aria-expanded", String(isOpen));
  });

  document.getElementById("blackoutToggleBtn").addEventListener("click", () => {
    haptic(10);
    setBlackout(!cinemaBlackout);
  });

  document.addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    if (btn.dataset.mode) { haptic(8); switchMode(btn.dataset.mode); return; }
    if (btn.dataset.key) { haptic(10); sendCommand({ type: "key", code: btn.dataset.key }); return; }
    if (btn.dataset.shortcut) { haptic(10); sendCommand({ type: "shortcut", name: btn.dataset.shortcut }); return; }
    if (btn.dataset.media) { haptic(12); sendCommand({ type: "media", code: btn.dataset.media }); return; }
    if (btn.dataset.char) { haptic(10); sendCommand({ type: "text", content: btn.dataset.char, submit: false }); }
  });

  // --- GENERADOR DE TECLADO (MÓVIL + EMOJIS + 60% + TKL) ---
  const KB_LAYOUTS = {
    mobile_alpha: [
      ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"],
      ["Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P"],
      ["A", "S", "D", "F", "G", "H", "J", "K", "L", "Ñ"],
      [{ l: "⇧", sticky: "Shift", mod: true, w: "w-1-5" }, "Z", "X", "C", "V", "B", "N", "M", { l: "⌫", code: "Backspace", mod: true, w: "w-1-5" }],
      [{ l: "?123", toggleSymbols: true, mod: true, w: "w-1-25" }, { l: "😀", toggleEmoji: true, emojiKey: true }, ",", { l: "Espacio", code: "Space", w: "w-space" }, ".", { l: "↵", code: "Enter", mod: true, w: "w-1-25" }]
    ],
    mobile_symbols: [
      ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"],
      ["@", "#", "$", "%", "&", "-", "+", "(", ")", "/"],
      ["¿", "¡", "*", "\"", "'", ":", ";", "!", "?", "~"],
      ["[", "]", "{", "}", "\\", "|", "<", ">", { l: "⌫", code: "Backspace", mod: true, w: "w-1-5" }],
      [{ l: "ABC", toggleSymbols: true, mod: true, w: "w-1-25" }, { l: "😀", toggleEmoji: true, emojiKey: true }, "_", { l: "Espacio", code: "Space", w: "w-space" }, "=", { l: "↵", code: "Enter", mod: true, w: "w-1-25" }]
    ],
    mobile_emoji: [
      [{ l: "😀", emojiChar: "😀" }, { l: "😂", emojiChar: "😂" }, { l: "🤣", emojiChar: "🤣" }, { l: "😊", emojiChar: "😊" }, { l: "😍", emojiChar: "😍" }, { l: "🥳", emojiChar: "🥳" }, { l: "😎", emojiChar: "😎" }, { l: "🤔", emojiChar: "🤔" }, { l: "😅", emojiChar: "😅" }, { l: "😭", emojiChar: "😭" }],
      [{ l: "👍", emojiChar: "👍" }, { l: "👎", emojiChar: "👎" }, { l: "👏", emojiChar: "👏" }, { l: "🙌", emojiChar: "🙌" }, { l: "🙏", emojiChar: "🙏" }, { l: "🔥", emojiChar: "🔥" }, { l: "❤️", emojiChar: "❤️" }, { l: "💯", emojiChar: "💯" }, { l: "✨", emojiChar: "✨" }, { l: "🎉", emojiChar: "🎉" }],
      [{ l: "👀", emojiChar: "👀" }, { l: "💀", emojiChar: "💀" }, { l: "🤯", emojiChar: "🤯" }, { l: "😴", emojiChar: "😴" }, { l: "🥺", emojiChar: "🥺" }, { l: "😡", emojiChar: "😡" }, { l: "🤝", emojiChar: "🤝" }, { l: "💪", emojiChar: "💪" }, { l: "👌", emojiChar: "👌" }, { l: "🫡", emojiChar: "🫡" }],
      [{ l: "🎬", emojiChar: "🎬" }, { l: "🍿", emojiChar: "🍿" }, { l: "🎮", emojiChar: "🎮" }, { l: "🎵", emojiChar: "🎵" }, { l: "☕", emojiChar: "☕" }, { l: "🍕", emojiChar: "🍕" }, { l: "🚀", emojiChar: "🚀" }, { l: "✅", emojiChar: "✅" }, { l: "⌫", code: "Backspace", mod: true, w: "w-1-5" }],
      [{ l: "ABC", exitEmoji: true, mod: true, w: "w-1-5" }, { l: "?123", toggleSymbols: true, mod: true, w: "w-1-25" }, { l: "Espacio", code: "Space", w: "w-space" }, { l: "↵", code: "Enter", mod: true, w: "w-1-5" }]
    ],
    compact60: [
      ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "'", "¿", { l: "⌫", code: "Backspace", mod: true, w: "w-1-5" }],
      [{ l: "Tab", code: "Tab", mod: true, w: "w-1-25" }, "Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P", "´", "+"],
      [{ l: "Mayús", sticky: "Shift", mod: true, w: "w-1-5" }, "A", "S", "D", "F", "G", "H", "J", "K", "L", "Ñ", "{", { l: "↵", code: "Enter", mod: true, w: "w-1-5" }],
      [{ l: "Shift", sticky: "Shift", mod: true, w: "w-1-5" }, "<", "Z", "X", "C", "V", "B", "N", "M", ",", ".", "-", { l: "↑", code: "ArrowUp", mod: true }],
      [{ l: "Ctrl", sticky: "Ctrl", mod: true, w: "w-1-25" }, { l: "Win", sticky: "Win", mod: true }, { l: "Alt", sticky: "Alt", mod: true }, { l: "Espacio", code: "Space", w: "w-space" }, { l: "AltGr", sticky: "AltGr", mod: true }, { l: "←", code: "ArrowLeft", mod: true }, { l: "↓", code: "ArrowDown", mod: true }, { l: "→", code: "ArrowRight", mod: true }]
    ],
    tkl: [
      [{ l: "Esc", code: "Escape", mod: true, fn: true }, { l: "F1", code: "F1", fn: true }, { l: "F2", code: "F2", fn: true }, { l: "F3", code: "F3", fn: true }, { l: "F4", code: "F4", fn: true }, { l: "F5", code: "F5", fn: true }, { l: "F6", code: "F6", fn: true }, { l: "F7", code: "F7", fn: true }, { l: "F8", code: "F8", fn: true }, { l: "F9", code: "F9", fn: true }, { l: "F10", code: "F10", fn: true }, { l: "F11", code: "F11", fn: true }, { l: "F12", code: "F12", fn: true }, { l: "Imp", code: "PrintScreen", mod: true, fn: true }, { l: "Supr", code: "Delete", mod: true, fn: true }],
      ["|", "1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "'", "¿", { l: "⌫", code: "Backspace", mod: true, w: "w-1-5" }],
      [{ l: "Tab", code: "Tab", mod: true, w: "w-1-25" }, "Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P", "´", "+"],
      [{ l: "Bloq", code: "CapsLock", mod: true, w: "w-1-5" }, "A", "S", "D", "F", "G", "H", "J", "K", "L", "Ñ", "{", { l: "↵", code: "Enter", mod: true, w: "w-1-5" }],
      [{ l: "Shift", sticky: "Shift", mod: true, w: "w-1-5" }, "<", "Z", "X", "C", "V", "B", "N", "M", ",", ".", "-", { l: "↑", code: "ArrowUp", mod: true }, { l: "Shift", sticky: "Shift", mod: true, w: "w-1-25" }],
      [{ l: "Ctrl", sticky: "Ctrl", mod: true, w: "w-1-25" }, { l: "Win", sticky: "Win", mod: true }, { l: "Alt", sticky: "Alt", mod: true }, { l: "Espacio", code: "Space", w: "w-space" }, { l: "AltGr", sticky: "AltGr", mod: true }, { l: "Ctrl", sticky: "Ctrl", mod: true }, { l: "←", code: "ArrowLeft", mod: true }, { l: "↓", code: "ArrowDown", mod: true }, { l: "→", code: "ArrowRight", mod: true }]
    ]
  };

  const accentPopup = document.getElementById("accentPopup");

  function hideAccentPopup() {
    accentPopup.style.display = "none";
    accentPopup.innerHTML = "";
  }

  function showAccentPopup(baseLetter) {
    const variants = ACCENT_VARIANTS[baseLetter];
    if (!variants) return;
    accentPopup.innerHTML = "";
    variants.forEach(v => {
      const ch = stickyMods.Shift ? v.toUpperCase() : v.toLowerCase();
      const b = document.createElement("button");
      b.type = "button";
      b.className = "keycap accent-outline";
      b.textContent = ch;
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        haptic(12);
        sendCommand({ type: "text", content: ch, submit: false });
        if (stickyMods.Shift) { stickyMods.Shift = false; renderKeyboard(); }
        hideAccentPopup();
      });
      accentPopup.appendChild(b);
    });
    accentPopup.style.display = "flex";
  }

  document.addEventListener("pointerdown", (e) => {
    if (accentPopup.style.display === "flex" && !accentPopup.contains(e.target)) hideAccentPopup();
  });

  function setKeyboardLayout(layoutName) {
    currentKbLayout = layoutName;
    if (layoutName !== "mobile") kbEmojiMode = false;
    hideAccentPopup();
    document.querySelectorAll("[data-kb-layout]").forEach(p => {
      p.classList.toggle("active", p.dataset.kbLayout === layoutName);
    });
    if (currentMode === "keyboard") updateModeVisualState();
    renderKeyboard();
  }

  document.querySelectorAll("[data-kb-layout]").forEach(pill => {
    pill.addEventListener("click", () => { haptic(8); setKeyboardLayout(pill.dataset.kbLayout); });
  });

  function emitKeyTap(keyDef) {
    const activeMods = Object.keys(stickyMods).filter(k => stickyMods[k]);
    if (typeof keyDef === "string") {
      sendCommand({
        type: "key_tap",
        key: keyDef,
        char: stickyMods.Shift ? keyDef.toUpperCase() : keyDef.toLowerCase(),
        modifiers: activeMods
      });
    } else if (keyDef.code) {
      sendCommand({ type: "key_tap", code: keyDef.code, modifiers: activeMods });
    }
    let hadSticky = false;
    Object.keys(stickyMods).forEach(m => { if (stickyMods[m]) { stickyMods[m] = false; hadSticky = true; } });
    if (hadSticky) renderKeyboard();
  }

  function renderKeyboard() {
    const container = document.getElementById("keyboardContainer");
    container.innerHTML = "";
    let keySetName = currentKbLayout;
    if (currentKbLayout === "mobile") {
      keySetName = kbEmojiMode ? "mobile_emoji" : (kbSymbolsMode ? "mobile_symbols" : "mobile_alpha");
    }

    (KB_LAYOUTS[keySetName] || KB_LAYOUTS.mobile_alpha).forEach(row => {
      const rowEl = document.createElement("div");
      rowEl.className = "kb-row";

      row.forEach(item => {
        const isObj = typeof item === "object";
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "keycap kb-key";

        if (isObj) {
          if (item.mod) btn.classList.add("mod");
          if (item.fn) btn.classList.add("fn-key");
          if (item.emojiKey || item.emojiChar) btn.classList.add("emoji-key");
          if (item.w) btn.classList.add(item.w);
          if (item.sticky && stickyMods[item.sticky]) btn.classList.add("pressed", "accent-outline");
          btn.textContent = item.l;
        } else {
          btn.textContent = stickyMods.Shift ? item.toUpperCase() : item.toLowerCase();
        }

        let accentTimer = null;
        let openedAccent = false;

        if (!isObj && ACCENT_VARIANTS[item]) {
          btn.addEventListener("pointerdown", () => {
            openedAccent = false;
            accentTimer = setTimeout(() => { openedAccent = true; haptic(14); showAccentPopup(item); }, 340);
          });
          ["pointerup", "pointerleave", "pointercancel"].forEach(ev => {
            btn.addEventListener(ev, () => {
              if (accentTimer !== null) { clearTimeout(accentTimer); accentTimer = null; }
            });
          });
        }

        btn.addEventListener("click", () => {
          if (openedAccent) { openedAccent = false; return; }
          haptic(10);
          if (isObj && item.emojiChar) { sendCommand({ type: "text", content: item.emojiChar, submit: false }); return; }
          if (isObj && item.toggleEmoji) { kbEmojiMode = true; renderKeyboard(); return; }
          if (isObj && item.exitEmoji) { kbEmojiMode = false; kbSymbolsMode = false; renderKeyboard(); return; }
          if (isObj && item.toggleSymbols) { kbEmojiMode = false; kbSymbolsMode = !kbSymbolsMode; renderKeyboard(); return; }
          if (isObj && item.sticky) { stickyMods[item.sticky] = !stickyMods[item.sticky]; renderKeyboard(); return; }
          emitKeyTap(item);
        });

        rowEl.appendChild(btn);
      });

      container.appendChild(rowEl);
    });
  }

  // --- TEMPORIZADOR E INICIALIZACIÓN ---
  setInterval(() => {
    if (!authenticated || isPersistentSession || !sessionExpiresAt) return;
    sessionTimerEl.textContent = formatDurationShort(Math.max(0, Math.floor((sessionExpiresAt - Date.now()) / 1000)));
  }, 1000);

  hostIpLabel.textContent = location.hostname || "LAN";
  loadCalibrationForAccount("guest");
  setMouseSubmode(currentMouseSub, false);
  renderSavedProfiles();
  renderKeyboard();

  const existingTok = getSavedGuestToken();
  if (existingTok) openSocket({ kind: "guest_resume", token: existingTok });
})();