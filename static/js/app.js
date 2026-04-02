const API_BASES = window.location.port === "5500"
  ? ["http://127.0.0.1:5000", "http://localhost:5000", "http://127.0.0.1:8000", "http://localhost:8000"]
  : [window.location.origin];

let activeApiBase = API_BASES[0];

const state = {
  sessionId: null,
  aadhaar: "",
  captchaText: "",
  serverPubPem: "",
  signingPubPem: "",
  hkdfSaltB64: "",
  ecdhKeys: null,
  sessionKey: null,
  modelLoaded: false,
  modelPlainBuffer: null,
  modelVersion: null,
  modelRuntime: null,
  expectedPasskey: "",
  attemptsLeft: 3,
  countdown: 30,
  timerHandle: null,
  stream: null,
  frameLoopHandle: null,
  frameBusy: false,
  faceModelsReady: false,
  eyeState: "open",
  blinkCount: 0,
  livenessVerified: false,
  spoofDetected: false,
  stillFrameCount: 0,
  lastFaceCenter: null,
  lastFaceArea: 0,
  strongFaceFrameStreak: 0,
  earHistory: [],
  openEarBaseline: 0,
  lastBlinkAt: 0,
  lastMovementAt: 0,
  lastEarLogAt: 0,
  movementDetected: false,
  stablePresenceDetected: false,
  stableSinceTs: 0,
  faceStableSinceTs: 0,
  authInProgress: false,
  blocked: false,
  modalBackdrop: null,
  activePopup: null,
};

const el = {
  aadhaar: document.getElementById("aadhaar"),
  authForm: document.getElementById("auth-form"),
  startBtn: document.getElementById("start-btn"),
  statusBanner: document.getElementById("status-banner"),
  statusText: document.getElementById("status-text"),
  spinner: document.getElementById("spinner"),
  captchaPanel: document.getElementById("captcha-panel"),
  captchaQuestion: document.getElementById("captcha-question"),
  captchaCanvasWrap: document.getElementById("captcha-canvas-wrap"),
  captchaAnswer: document.getElementById("captcha-answer"),
  captchaRefreshBtn: document.getElementById("captcha-refresh-btn"),
  captchaAudioBtn: document.getElementById("captcha-audio-btn"),
  passkeyPanel: document.getElementById("passkey-panel"),
  deliveredPasskey: document.getElementById("delivered-passkey"),
  passkeyInput: document.getElementById("passkey-input"),
  attemptsLeft: document.getElementById("attempts-left"),
  passkeyBtn: document.getElementById("passkey-btn"),
  cameraModal: document.getElementById("camera-modal"),
  cameraVideo: document.getElementById("camera-video"),
  cameraOverlay: document.getElementById("camera-overlay"),
  blinkCountValue: document.getElementById("blink-count-value"),
  livenessStatusText: document.getElementById("liveness-status-text"),
  faceMatchStatusText: document.getElementById("face-match-status-text"),
};

let captchaCanvas = null;
const CAPTCHA_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const BLINK_TARGET = 1;
const EAR_CLOSED_THRESHOLD = 0.18;
const EAR_OPEN_THRESHOLD = 0.22;
const LIVENESS_TIMEOUT_MS = 45000;
const EAR_SMOOTHING_WINDOW = 5;
const BLINK_DEBOUNCE_MS = 650;
const MIN_TRACKING_CONFIDENCE = 0.45;
const EAR_RELATIVE_DROP_RATIO = 0.17;
const EAR_RELATIVE_RECOVERY_RATIO = 0.08;
const HEAD_MOVEMENT_THRESHOLD = 0.015;
const STABLE_PRESENCE_CONFIDENCE = 0.85;
const STABLE_PRESENCE_MS = 3500;
const STABLE_MOTION_THRESHOLD = 0.0035;
const STABLE_AREA_DELTA_THRESHOLD = 0.012;
const MIN_LIVENESS_RUNTIME_MS = 4000;
const FACE_STABILITY_GATE_MS = 2000;
const MOVEMENT_DEBOUNCE_MS = 700;
const MODEL_SEPARATOR = "\n__UIDAI_SECURE_MODEL_PAYLOAD__\n";

function logStep(message) {
  console.log(`[flow] ${message}`);
}

function setStatus(text, mode = "info", loading = false) {
  if (!el.statusText || !el.statusBanner || !el.spinner) return;
  el.statusText.textContent = text;
  el.statusBanner.className = `status-banner ${mode}`;
  el.spinner.classList.toggle("hidden", !loading);
}

function showCaptchaSection(visible) {
  if (!el.captchaPanel) return;
  el.captchaPanel.classList.toggle("hidden", !visible);
}

function ensureModalBackdrop() {
  if (state.modalBackdrop) return state.modalBackdrop;
  const backdrop = document.createElement("div");
  backdrop.className = "flow-modal-backdrop hidden";
  document.body.appendChild(backdrop);
  state.modalBackdrop = backdrop;
  return backdrop;
}

function openPopup(panelEl, variant = "default") {
  if (!panelEl) return;
  const backdrop = ensureModalBackdrop();
  if (!panelEl.__portalOriginalParent) {
    panelEl.__portalOriginalParent = panelEl.parentNode;
    panelEl.__portalOriginalNext = panelEl.nextSibling;
  }
  if (panelEl.parentNode !== document.body) {
    document.body.appendChild(panelEl);
  }
  panelEl.classList.remove("hidden");
  panelEl.classList.add("flow-popup-card");
  panelEl.classList.toggle("flow-popup-camera", variant === "camera");
  backdrop.classList.remove("hidden");
  document.body.classList.add("modal-lock");
  state.activePopup = panelEl;
}

function closePopup(panelEl) {
  if (!panelEl) return;
  panelEl.classList.remove("flow-popup-card");
  panelEl.classList.remove("flow-popup-camera");
  if (panelEl.__portalOriginalParent) {
    const parent = panelEl.__portalOriginalParent;
    const next = panelEl.__portalOriginalNext;
    if (next && next.parentNode === parent) {
      parent.insertBefore(panelEl, next);
    } else {
      parent.appendChild(panelEl);
    }
  }
  panelEl.classList.add("hidden");
  if (state.activePopup === panelEl) {
    state.activePopup = null;
  }
  if (!state.activePopup && state.modalBackdrop) {
    state.modalBackdrop.classList.add("hidden");
    document.body.classList.remove("modal-lock");
  }
}

function b64ToU8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function u8ToB64(arr) {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < arr.length; i += step) {
    bin += String.fromCharCode(...arr.subarray(i, i + step));
  }
  return btoa(bin);
}

function pemToArrayBuffer(pem) {
  const clean = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return b64ToU8(clean).buffer;
}

async function importEcdhPublicKey(pem) {
  return crypto.subtle.importKey("spki", pemToArrayBuffer(pem), { name: "ECDH", namedCurve: "P-256" }, false, []);
}

async function exportPublicPem(key) {
  const spki = await crypto.subtle.exportKey("spki", key);
  const b64 = u8ToB64(new Uint8Array(spki));
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
}

async function deriveSessionKey(privateKey, serverPem, hkdfSaltB64) {
  const serverKey = await importEcdhPublicKey(serverPem);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: serverKey }, privateKey, 256);
  const baseKey = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: b64ToU8(hkdfSaltB64),
      info: new TextEncoder().encode("uidai-browser-model-session-v2"),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}

async function decryptGcm(ciphertextB64, ivB64, key, aadText = "") {
  const algo = { name: "AES-GCM", iv: b64ToU8(ivB64) };
  if (aadText) {
    algo.additionalData = new TextEncoder().encode(aadText);
  }
  return crypto.subtle.decrypt(algo, key, b64ToU8(ciphertextB64));
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function importEcdsaPublicKey(pem) {
  return crypto.subtle.importKey(
    "spki",
    pemToArrayBuffer(pem),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
}

function trimLeadingZeros(bytes) {
  let idx = 0;
  while (idx < bytes.length - 1 && bytes[idx] === 0) idx += 1;
  return bytes.subarray(idx);
}

function rawToDerEcdsaSignature(rawSig, keyBytes = 32) {
  if (rawSig.length !== keyBytes * 2) {
    throw new Error("Invalid raw signature length.");
  }
  const r = trimLeadingZeros(rawSig.subarray(0, keyBytes));
  const s = trimLeadingZeros(rawSig.subarray(keyBytes));
  const rNeedsPad = (r[0] & 0x80) !== 0;
  const sNeedsPad = (s[0] & 0x80) !== 0;
  const rLen = r.length + (rNeedsPad ? 1 : 0);
  const sLen = s.length + (sNeedsPad ? 1 : 0);
  const totalLen = 2 + rLen + 2 + sLen;
  const der = new Uint8Array(2 + totalLen);
  let o = 0;
  der[o++] = 0x30;
  der[o++] = totalLen;
  der[o++] = 0x02;
  der[o++] = rLen;
  if (rNeedsPad) der[o++] = 0x00;
  der.set(r, o);
  o += r.length;
  der[o++] = 0x02;
  der[o++] = sLen;
  if (sNeedsPad) der[o++] = 0x00;
  der.set(s, o);
  return der;
}

function derToRawEcdsaSignature(derSig, keyBytes = 32) {
  if (!derSig || derSig.length < 8 || derSig[0] !== 0x30) {
    throw new Error("Invalid DER signature format.");
  }
  let idx = 1;
  const seqLen = derSig[idx++];
  if (seqLen + 2 > derSig.length) {
    throw new Error("Malformed DER signature length.");
  }
  if (derSig[idx++] !== 0x02) throw new Error("DER signature missing R integer.");
  const rLen = derSig[idx++];
  let r = derSig.subarray(idx, idx + rLen);
  idx += rLen;
  if (derSig[idx++] !== 0x02) throw new Error("DER signature missing S integer.");
  const sLen = derSig[idx++];
  let s = derSig.subarray(idx, idx + sLen);

  if (r.length > keyBytes && r[0] === 0x00) r = r.subarray(1);
  if (s.length > keyBytes && s[0] === 0x00) s = s.subarray(1);
  if (r.length > keyBytes || s.length > keyBytes) {
    throw new Error("DER signature component exceeds expected key size.");
  }

  const raw = new Uint8Array(keyBytes * 2);
  raw.set(r, keyBytes - r.length);
  raw.set(s, keyBytes * 2 - s.length);
  return raw;
}

async function verifyModelSignature(hashHex, signatureB64, signingPem) {
  if (!signatureB64 || !signingPem) return { ok: true, format: "skipped" };
  const key = await importEcdsaPublicKey(signingPem);
  const message = new TextEncoder().encode(hashHex);
  const signatureBytes = b64ToU8(signatureB64);

  // Try as-is first.
  const direct = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    signatureBytes,
    message
  );
  if (direct) return { ok: true, format: "direct" };

  // Try DER -> RAW (for environments expecting IEEE-P1363 raw format).
  try {
    const rawSig = derToRawEcdsaSignature(signatureBytes);
    const asRaw = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      rawSig,
      message
    );
    if (asRaw) return { ok: true, format: "der_to_raw" };
  } catch (_) {
    // ignore conversion error and continue
  }

  // Try RAW -> DER (for environments expecting ASN.1 DER format).
  try {
    const derSig = rawToDerEcdsaSignature(signatureBytes);
    const asDer = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      derSig,
      message
    );
    if (asDer) return { ok: true, format: "raw_to_der" };
  } catch (_) {
    // ignore conversion error and fail below
  }

  return { ok: false, format: "none" };
}

function parseModelManifestFromBuffer(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const marker = new TextEncoder().encode(MODEL_SEPARATOR);
  let markerIndex = -1;
  for (let i = 0; i <= bytes.length - marker.length; i += 1) {
    let hit = true;
    for (let j = 0; j < marker.length; j += 1) {
      if (bytes[i + j] !== marker[j]) {
        hit = false;
        break;
      }
    }
    if (hit) {
      markerIndex = i;
      break;
    }
  }
  if (markerIndex < 0) {
    throw new Error("Secure model manifest separator not found.");
  }

  const jsonBytes = bytes.subarray(0, markerIndex);
  const jsonText = new TextDecoder().decode(jsonBytes);
  return JSON.parse(jsonText);
}

function euclideanDistance(p1, p2) {
  const dx = Number(p1.x) - Number(p2.x);
  const dy = Number(p1.y) - Number(p2.y);
  return Math.hypot(dx, dy);
}

function computeEAR(eyePoints) {
  if (!eyePoints || eyePoints.length < 6) return 0;
  const p1 = eyePoints[0];
  const p2 = eyePoints[1];
  const p3 = eyePoints[2];
  const p4 = eyePoints[3];
  const p5 = eyePoints[4];
  const p6 = eyePoints[5];
  const vertical = euclideanDistance(p2, p6) + euclideanDistance(p3, p5);
  const horizontal = euclideanDistance(p1, p4) * 2;
  if (!horizontal) return 0;
  return vertical / horizontal;
}

function pushEarAndGetSmoothed(earValue) {
  if (!Number.isFinite(earValue) || earValue <= 0) {
    return null;
  }
  state.earHistory.push(earValue);
  if (state.earHistory.length > EAR_SMOOTHING_WINDOW) {
    state.earHistory.shift();
  }
  const sum = state.earHistory.reduce((acc, val) => acc + val, 0);
  return sum / state.earHistory.length;
}

function sigmoid(x) {
  return 1 / (1 + Math.exp(-x));
}

function inferLivenessScore(features) {
  const model = state.modelRuntime?.liveness_model;
  if (!model) {
    const fallback = 0.35 + features.motion * 0.9 + features.area_delta * 1.6 + features.blink_score * 0.6;
    return Math.max(0, Math.min(1, fallback));
  }

  const input = [features.motion, features.area_delta, features.blink_score];
  const dense1 = [];
  for (let col = 0; col < model.dense1_kernel[0].length; col += 1) {
    let acc = Number(model.dense1_bias[col] || 0);
    for (let row = 0; row < input.length; row += 1) {
      acc += input[row] * Number(model.dense1_kernel[row][col] || 0);
    }
    dense1.push(Math.max(0, acc));
  }

  let dense2 = Number(model.dense2_bias?.[0] || 0);
  for (let i = 0; i < dense1.length; i += 1) {
    dense2 += dense1[i] * Number(model.dense2_kernel[i][0] || 0);
  }
  return Math.max(0, Math.min(1, sigmoid(dense2)));
}

function waitForVideoReady(videoEl) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Camera stream initialization timed out.")), 10000);
    const done = () => {
      clearTimeout(timeout);
      resolve();
    };
    videoEl.onloadedmetadata = done;
    videoEl.oncanplay = done;
  });
}

function captureFrameAsDataUrl(videoEl) {
  const canvas = document.createElement("canvas");
  canvas.width = videoEl.videoWidth || 640;
  canvas.height = videoEl.videoHeight || 480;
  const ctx = canvas.getContext("2d");
  ctx.drawImage(videoEl, 0, 0, canvas.width, canvas.height);
  return canvas.toDataURL("image/jpeg", 0.92);
}

async function clearLegacyModelCache() {
  const localKeys = ["ml_model_v1", "secure_model_bundle", "secure_model_hash"];
  for (const key of localKeys) {
    try {
      localStorage.removeItem(key);
    } catch (_) {
      // ignore storage errors
    }
  }

  if (!window.indexedDB) return;
  const dbNames = ["uidai-model-cache", "uidai-secure-model-cache", "tfjs-models"];
  await Promise.all(
    dbNames.map(
      (dbName) =>
        new Promise((resolve) => {
          const req = indexedDB.deleteDatabase(dbName);
          req.onsuccess = () => resolve();
          req.onerror = () => resolve();
          req.onblocked = () => resolve();
        })
    )
  );
  logStep("Legacy model cache cleared");
}

function updateCameraStatusUI({ blinkCount, livenessText, faceText }) {
  if (typeof blinkCount === "number" && el.blinkCountValue) {
    el.blinkCountValue.textContent = `${blinkCount} / ${BLINK_TARGET}`;
  }
  if (typeof livenessText === "string" && el.livenessStatusText) {
    el.livenessStatusText.textContent = livenessText;
  }
  if (typeof faceText === "string" && el.faceMatchStatusText) {
    el.faceMatchStatusText.textContent = faceText;
  }
}

function drawOverlay(faceDetection, overlayText) {
  if (!el.cameraOverlay) return;
  const ctx = el.cameraOverlay.getContext("2d");
  if (!ctx) return;
  const { width, height } = el.cameraOverlay;
  ctx.clearRect(0, 0, width, height);

  if (faceDetection?.box) {
    const box = faceDetection.box;
    ctx.strokeStyle = "#19a74b";
    ctx.lineWidth = 2.5;
    ctx.strokeRect(box.x, box.y, box.width, box.height);
  }

  ctx.fillStyle = "rgba(0, 0, 0, 0.62)";
  ctx.fillRect(0, height - 46, width, 46);
  ctx.fillStyle = "#ffffff";
  ctx.font = "16px 'Segoe UI'";
  ctx.fillText(overlayText, 12, height - 16);
}

async function fetchJson(path, options = {}) {
  let lastErr = null;
  for (const base of API_BASES) {
    try {
      const res = await fetch(`${base}${path}`, options);
      const payload = await res.json();
      activeApiBase = base;
      return { res, payload };
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(`Backend not reachable. ${lastErr ? lastErr.message : ""}`);
}

function ensureCaptchaCanvas() {
  if (captchaCanvas) return captchaCanvas;
  captchaCanvas = document.createElement("canvas");
  captchaCanvas.width = 170;
  captchaCanvas.height = 52;
  captchaCanvas.id = "captcha-distorted-canvas";
  captchaCanvas.style.border = "1px solid #c8d9f1";
  captchaCanvas.style.borderRadius = "8px";
  captchaCanvas.style.background = "#f8fbff";
  el.captchaCanvasWrap.appendChild(captchaCanvas);
  return captchaCanvas;
}

function generateCaptcha(length = 6, providedText = "") {
  if (providedText && typeof providedText === "string") {
    state.captchaText = providedText.toUpperCase();
    return state.captchaText;
  }

  const safeLength = Math.min(6, Math.max(5, Number(length) || 6));
  let out = "";
  for (let i = 0; i < safeLength; i += 1) {
    const idx = Math.floor(Math.random() * CAPTCHA_ALPHABET.length);
    out += CAPTCHA_ALPHABET[idx];
  }
  state.captchaText = out;
  return out;
}

function drawCaptcha(captchaText) {
  const canvas = ensureCaptchaCanvas();
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;

  ctx.clearRect(0, 0, w, h);
  const grad = ctx.createLinearGradient(0, 0, w, h);
  grad.addColorStop(0, "#fbfdff");
  grad.addColorStop(1, "#eef4fb");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, w, h);

  // Curved noise lines
  for (let i = 0; i < 7; i += 1) {
    ctx.strokeStyle = `rgba(13,85,165,${0.12 + Math.random() * 0.25})`;
    ctx.lineWidth = 0.8 + Math.random() * 1.2;
    ctx.beginPath();
    ctx.moveTo(0, Math.random() * h);
    ctx.bezierCurveTo(
      Math.random() * w,
      Math.random() * h,
      Math.random() * w,
      Math.random() * h,
      w,
      Math.random() * h
    );
    ctx.stroke();
  }

  const fonts = [
    "bold 30px 'Segoe UI'",
    "italic 29px 'Trebuchet MS'",
    "bold 31px 'Arial'",
    "600 30px 'Verdana'",
  ];

  for (let i = 0; i < captchaText.length; i += 1) {
    const x = 14 + i * 25 + (Math.random() * 4 - 2);
    const y = 34 + (Math.random() * 8 - 4);
    const angle = (Math.random() * 28 - 14) * (Math.PI / 180);
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(angle);
    ctx.font = fonts[Math.floor(Math.random() * fonts.length)];
    ctx.fillStyle = `rgb(${20 + Math.floor(Math.random() * 45)}, ${30 + Math.floor(Math.random() * 40)}, ${60 + Math.floor(Math.random() * 50)})`;
    ctx.fillText(captchaText[i], 0, 0);
    ctx.restore();
  }

  // Dot noise
  for (let i = 0; i < 130; i += 1) {
    ctx.fillStyle = `rgba(0,0,0,${0.04 + Math.random() * 0.16})`;
    const size = Math.random() > 0.8 ? 1.8 : 1;
    ctx.fillRect(Math.random() * w, Math.random() * h, size, size);
  }

  // Light hatch overlay
  for (let x = -h; x < w; x += 14) {
    ctx.strokeStyle = "rgba(255,255,255,0.2)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x + h, h);
    ctx.stroke();
  }
}

function renderCaptchaImage(captchaText) {
  drawCaptcha(captchaText);
}

function playCaptchaAudio() {
  if (!window.speechSynthesis || !state.captchaText) return;
  const utterance = new SpeechSynthesisUtterance(`Captcha characters are ${state.captchaText.split("").join(" ")}`);
  utterance.rate = 0.85;
  speechSynthesis.cancel();
  speechSynthesis.speak(utterance);
}

function resetSessionState() {
  closeCameraModal();
  state.sessionId = null;
  state.aadhaar = "";
  state.captchaText = "";
  state.serverPubPem = "";
  state.signingPubPem = "";
  state.hkdfSaltB64 = "";
  state.ecdhKeys = null;
  state.sessionKey = null;
  state.expectedPasskey = "";
}

function stopKeyTimer() {
  if (state.timerHandle) {
    clearInterval(state.timerHandle);
    state.timerHandle = null;
  }
}

function updateAttemptTimerText() {
  el.attemptsLeft.textContent = `${state.attemptsLeft} | ${Math.max(0, state.countdown)}s`;
}

function startKeyTimer() {
  stopKeyTimer();
  state.countdown = 30;
  updateAttemptTimerText();
  state.timerHandle = setInterval(() => {
    state.countdown -= 1;
    updateAttemptTimerText();
    if (state.countdown <= 0) {
      stopKeyTimer();
      el.passkeyInput.disabled = true;
      el.passkeyBtn.disabled = true;
      setStatus("Key entry timed out. Session invalid.", "error", false);
      closePopup(el.passkeyPanel);
      resetSessionState();
      logStep("Key timeout");
    }
  }, 1000);
}

function blockUserAsBot(message) {
  state.blocked = true;
  stopKeyTimer();
  closePopup(el.passkeyPanel);
  el.startBtn.disabled = true;
  el.captchaRefreshBtn.disabled = true;
  el.captchaAudioBtn.disabled = true;
  el.captchaAnswer.disabled = true;
  el.aadhaar.disabled = true;
  setStatus(message || "User blocked as BOT.", "error", false);
}

function validateAadhaarInput(aadhaar) {
  return /^\d{12}$/.test(aadhaar);
}

function resetLivenessState() {
  state.eyeState = "open";
  state.blinkCount = 0;
  state.livenessVerified = false;
  state.spoofDetected = false;
  state.stillFrameCount = 0;
  state.lastFaceCenter = null;
  state.lastFaceArea = 0;
  state.strongFaceFrameStreak = 0;
  state.earHistory = [];
  state.openEarBaseline = 0;
  state.lastBlinkAt = 0;
  state.lastMovementAt = 0;
  state.lastEarLogAt = 0;
  state.movementDetected = false;
  state.stablePresenceDetected = false;
  state.stableSinceTs = 0;
  state.faceStableSinceTs = 0;
  state.authInProgress = false;
  updateCameraStatusUI({
    blinkCount: 0,
    livenessText: "Initializing liveness...",
    faceText: "Pending",
  });
  drawOverlay(null, "No face detected");
}

function stopCameraStream() {
  if (state.frameLoopHandle) {
    cancelAnimationFrame(state.frameLoopHandle);
    state.frameLoopHandle = null;
  }
  if (state.stream) {
    state.stream.getTracks().forEach((track) => track.stop());
    state.stream = null;
  }
  if (el.cameraVideo) {
    el.cameraVideo.pause();
    el.cameraVideo.srcObject = null;
  }
}

async function ensureFaceApiModelsReady() {
  if (state.faceModelsReady) return;
  if (!window.faceapi) {
    throw new Error("face-api.js is not available in browser.");
  }
  const modelUrl = `${activeApiBase}/models`;
  await faceapi.nets.tinyFaceDetector.loadFromUri(modelUrl);
  await faceapi.nets.faceLandmark68Net.loadFromUri(modelUrl);
  state.faceModelsReady = true;
  logStep("Face landmark models loaded");
}

async function loadSecureModelOnce() {
  if (state.modelLoaded && state.modelPlainBuffer) {
    logStep("Reusing already loaded secure model");
    return;
  }
  if (!state.sessionId || !state.sessionKey) {
    throw new Error("Session key missing. Restart authentication.");
  }

  logStep("Loading encrypted model bundle");
  const { res, payload } = await fetchJson(
    `/api/model/secure?session_id=${encodeURIComponent(state.sessionId)}&include_blob=1`
  );
  if (!res.ok || !payload.ok) {
    throw new Error(payload.error || "Unable to fetch secure model.");
  }

  const requiredFields = ["wrapped_key", "wrap_iv", "model_ciphertext", "model_iv", "hash"];
  for (const field of requiredFields) {
    if (!payload[field]) {
      throw new Error(`Secure model response missing ${field}.`);
    }
  }

  try {
    const cipherBytes = b64ToU8(payload.model_ciphertext);
    logStep(`Encrypted model bytes=${cipherBytes.byteLength}`);
    if (payload.cipher_hash) {
      const computedCipherHash = await sha256Hex(cipherBytes.buffer);
      logStep(`Cipher hash expected=${payload.cipher_hash} actual=${computedCipherHash}`);
      if (computedCipherHash.toLowerCase() !== String(payload.cipher_hash).toLowerCase()) {
        throw new Error("Encrypted model hash mismatch.");
      }
    }

    const rawContentKey = await decryptGcm(payload.wrapped_key, payload.wrap_iv, state.sessionKey, state.sessionId);
    const contentKey = await crypto.subtle.importKey("raw", rawContentKey, { name: "AES-GCM" }, false, ["decrypt"]);
    const plainBuffer = await decryptGcm(payload.model_ciphertext, payload.model_iv, contentKey);
    const plainBytes = new Uint8Array(plainBuffer);
    logStep(`Decrypted model size=${plainBytes.byteLength}`);
    if ((plainBuffer.byteLength || 0) < 5_000_000) {
      throw new Error(`Secure model size too small (${plainBuffer.byteLength} bytes).`);
    }
    if (payload.size_bytes && Number(payload.size_bytes) !== plainBytes.byteLength) {
      throw new Error(`Model size mismatch expected=${payload.size_bytes} actual=${plainBytes.byteLength}.`);
    }

    const previewText = new TextDecoder().decode(plainBytes.subarray(0, Math.min(50, plainBytes.length)));
    logStep(`Decrypted preview="${previewText.replace(/\s+/g, " ").trim()}"`);

    const computedHash = await sha256Hex(plainBuffer);
    logStep(`Plain hash expected=${payload.hash} actual=${computedHash}`);
    if (computedHash.toLowerCase() !== String(payload.hash).toLowerCase()) {
      throw new Error("Model integrity verification failed (hash mismatch).");
    }

    if (state.signingPubPem && payload.signature) {
      if (payload.signature_format) {
        logStep(`Signature format from backend=${payload.signature_format}`);
      }
      const signatureResult = await verifyModelSignature(computedHash, payload.signature, state.signingPubPem);
      logStep(`Signature check format=${signatureResult.format} ok=${signatureResult.ok}`);
      if (!signatureResult.ok) {
        throw new Error("Model signature verification failed.");
      }
    }

    const manifest = parseModelManifestFromBuffer(plainBuffer);
    const jsonOkay = typeof manifest === "object" && manifest !== null && !!manifest.model_id;
    logStep(`Manifest valid=${jsonOkay} model_id=${manifest.model_id || "n/a"} version=${manifest.version || "n/a"}`);
    if (!jsonOkay) {
      throw new Error("Model JSON manifest is invalid.");
    }

    state.modelPlainBuffer = plainBuffer;
    state.modelVersion = payload.version || manifest.version || "unknown";
    state.modelRuntime = manifest;
    state.modelLoaded = true;
    logStep(`Model loaded in-memory version=${state.modelVersion} bytes=${plainBuffer.byteLength}`);
  } catch (error) {
    await clearLegacyModelCache();
    state.modelLoaded = false;
    state.modelPlainBuffer = null;
    state.modelRuntime = null;
    throw error;
  }
}

async function openCameraModalAndStream() {
  resetLivenessState();
  openPopup(el.cameraModal, "camera");
  drawOverlay(null, "Starting camera...");
  updateCameraStatusUI({
    blinkCount: 0,
    livenessText: "Starting camera...",
    faceText: "Pending",
  });

  if (!navigator.mediaDevices?.getUserMedia) {
    closeCameraModal();
    throw new Error("Camera API unavailable in this browser.");
  }

  try {
    stopCameraStream();
    const stream = await navigator.mediaDevices.getUserMedia({
      video: {
        facingMode: "user",
        width: { ideal: 640 },
        height: { ideal: 640 },
      },
      audio: false,
    });
    state.stream = stream;
    el.cameraVideo.srcObject = stream;
    await waitForVideoReady(el.cameraVideo);
    await el.cameraVideo.play();

    const w = el.cameraVideo.videoWidth || 640;
    const h = el.cameraVideo.videoHeight || 480;
    el.cameraOverlay.width = w;
    el.cameraOverlay.height = h;
    logStep("Camera started");
  } catch (error) {
    closeCameraModal();
    throw error;
  }
}

async function callIdentityMatch(frameDataUrl) {
  const { res, payload } = await fetchJson("/api/identity/match", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      session_id: state.sessionId,
      aadhaar: state.aadhaar,
      image: frameDataUrl,
      tolerance: 0.62,
    }),
  });
  if (!res.ok || !payload.ok) {
    throw new Error(payload.error || "Identity match failed.");
  }
  return payload;
}

async function reportFinalAuthResult(matchPayload, livenessScore) {
  const { res, payload } = await fetchJson("/api/auth/result", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      session_id: state.sessionId,
      matched: Boolean(matchPayload?.matched),
      distance: Number(matchPayload?.distance ?? 1),
      liveness_score: Number(livenessScore || 0),
    }),
  });
  return { ok: res.ok && payload.ok, payload };
}

function closeCameraModal() {
  stopCameraStream();
  closePopup(el.cameraModal);
}

async function runCameraLivenessAndMatch() {
  await ensureFaceApiModelsReady();
  await openCameraModalAndStream();
  logStep("Inference running");
  setStatus("Initializing liveness...", "info", false);

  const detectorOpts = new faceapi.TinyFaceDetectorOptions({
    inputSize: 320,
    scoreThreshold: 0.35,
  });

  const startedAt = performance.now();

  return new Promise((resolve, reject) => {
    let finished = false;

    const finish = async (result) => {
      if (finished) return;
      finished = true;
      closeCameraModal();
      resolve(result);
    };

    const fail = async (error) => {
      if (finished) return;
      finished = true;
      closeCameraModal();
      reject(error instanceof Error ? error : new Error(String(error)));
    };

    const tick = async () => {
      if (finished) return;
      if (!state.stream) {
        await fail(new Error("Camera stream is not active."));
        return;
      }

      if (!state.frameBusy) {
        state.frameBusy = true;
        try {
          const elapsed = performance.now() - startedAt;
          if (!state.livenessVerified && elapsed > LIVENESS_TIMEOUT_MS) {
            throw new Error("Liveness timeout. Please retry authentication.");
          }

          const detections = await faceapi
            .detectAllFaces(el.cameraVideo, detectorOpts)
            .withFaceLandmarks();

          if (!detections.length) {
            state.strongFaceFrameStreak = 0;
            state.earHistory = [];
            state.faceStableSinceTs = 0;
            updateCameraStatusUI({
              livenessText: "Initializing liveness...",
              faceText: "No face detected",
            });
            drawOverlay(null, "No face detected");
          } else if (detections.length > 1) {
            state.strongFaceFrameStreak = 0;
            state.earHistory = [];
            state.faceStableSinceTs = 0;
            updateCameraStatusUI({
              livenessText: "Initializing liveness...",
              faceText: "Multiple faces detected",
            });
            drawOverlay(null, "Show only one face");
          } else {
            const detection = detections[0];
            const confidence = Number(detection?.detection?.score ?? 0);
            const confidenceText = confidence.toFixed(2);
            if (!state.lastFaceCenter) {
              logStep("Face detected");
            }

            const landmarks = detection.landmarks;
            const leftEye = landmarks.getLeftEye();
            const rightEye = landmarks.getRightEye();
            const leftEAR = computeEAR(leftEye);
            const rightEAR = computeEAR(rightEye);
            const rawEAR = (leftEAR + rightEAR) / 2;
            const smoothedEAR = pushEarAndGetSmoothed(rawEAR);
            const nowTs = performance.now();

            const box = detection.detection.box;
            const center = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
            const area = box.width * box.height;

            let motion = 0;
            let areaDelta = 0;
            if (state.lastFaceCenter) {
              const diag = Math.max(1, Math.hypot(el.cameraOverlay.width, el.cameraOverlay.height));
              motion = euclideanDistance(center, state.lastFaceCenter) / diag;
              areaDelta = Math.abs(area - state.lastFaceArea) / Math.max(1, state.lastFaceArea || area);
            }

            if (confidence >= MIN_TRACKING_CONFIDENCE) {
              if (!state.faceStableSinceTs) state.faceStableSinceTs = nowTs;
            } else {
              state.faceStableSinceTs = 0;
            }
            const stableGateReady = Boolean(state.faceStableSinceTs) && (nowTs - state.faceStableSinceTs >= FACE_STABILITY_GATE_MS);
            const runtimeReady = elapsed >= MIN_LIVENESS_RUNTIME_MS;

            if (
              stableGateReady &&
              !state.movementDetected &&
              motion > HEAD_MOVEMENT_THRESHOLD &&
              nowTs - state.lastMovementAt >= MOVEMENT_DEBOUNCE_MS
            ) {
              state.movementDetected = true;
              state.lastMovementAt = nowTs;
              logStep("Head movement detected");
            }

            if (stableGateReady && confidence >= MIN_TRACKING_CONFIDENCE && Number.isFinite(smoothedEAR)) {
              if (state.openEarBaseline <= 0) {
                state.openEarBaseline = smoothedEAR;
              } else if (state.eyeState === "open") {
                state.openEarBaseline = state.openEarBaseline * 0.9 + smoothedEAR * 0.1;
              }

              const dynamicClose = Math.min(
                EAR_CLOSED_THRESHOLD,
                state.openEarBaseline * (1 - EAR_RELATIVE_DROP_RATIO)
              );
              const dynamicOpen = Math.max(
                EAR_OPEN_THRESHOLD,
                state.openEarBaseline * (1 - EAR_RELATIVE_RECOVERY_RATIO)
              );

              if (state.eyeState === "open" && smoothedEAR < dynamicClose) {
                state.eyeState = "closed";
              } else if (state.eyeState === "closed" && smoothedEAR > dynamicOpen) {
                state.eyeState = "open";
                if (nowTs - state.lastBlinkAt >= BLINK_DEBOUNCE_MS) {
                  state.blinkCount += 1;
                  state.lastBlinkAt = nowTs;
                  logStep(`Blink detected (${state.blinkCount})`);
                }
              }
            }

            const blinkScore = Math.min(1, state.blinkCount / BLINK_TARGET);
            const livenessScore = inferLivenessScore({
              motion,
              area_delta: areaDelta,
              blink_score: blinkScore,
            });

            const blinkSignal = state.blinkCount >= BLINK_TARGET;
            const movementSignal = state.movementDetected;
            state.livenessVerified = runtimeReady && (blinkSignal || movementSignal);

            let livenessText = "Initializing liveness...";
            if (state.livenessVerified) {
              const passedBy = blinkSignal ? "Blink detected [OK]" : "Head movement detected [OK]";
              livenessText = `Liveness Passed [OK] (${passedBy})`;
            } else if (confidence < MIN_TRACKING_CONFIDENCE) {
              livenessText = "Initializing liveness...";
            } else if (!stableGateReady) {
              const waitMs = Math.max(0, FACE_STABILITY_GATE_MS - (nowTs - state.faceStableSinceTs));
              livenessText = `Hold still... ${Math.ceil(waitMs / 100) / 10}s`;
            } else if (!runtimeReady) {
              const remainingMs = Math.max(0, MIN_LIVENESS_RUNTIME_MS - elapsed);
              if (remainingMs <= 1200) {
                livenessText = "Almost done...";
              } else {
                livenessText = "Detecting face movement...";
              }
            } else {
              livenessText = "Detecting face movement...";
            }

            updateCameraStatusUI({
              blinkCount: state.blinkCount,
              livenessText,
              faceText: `Face Detected (${confidenceText})`,
            });

            drawOverlay(
              detection.detection,
              state.livenessVerified
                ? "Liveness Passed [OK]"
                : movementSignal
                ? "Head movement detected [OK]"
                : blinkSignal
                ? "Blink detected [OK]"
                : `Face detected ${confidenceText}`
            );

            if (nowTs - state.lastEarLogAt >= 600) {
              logStep(
                `EAR raw=${rawEAR.toFixed(3)} smooth=${Number.isFinite(smoothedEAR) ? smoothedEAR.toFixed(3) : "n/a"} conf=${confidenceText} motion=${motion.toFixed(4)} blink=${state.blinkCount} move=${movementSignal} gate=${stableGateReady} runtime=${runtimeReady}`
              );
              state.lastEarLogAt = nowTs;
            }

            if (state.livenessVerified && !state.authInProgress) {
              state.authInProgress = true;
              updateCameraStatusUI({ faceText: "Matching..." });
              logStep("Matching started");

              const frameDataUrl = captureFrameAsDataUrl(el.cameraVideo);
              const matchPayload = await callIdentityMatch(frameDataUrl);
              const authResult = await reportFinalAuthResult(matchPayload, livenessScore);

              if (authResult.ok && matchPayload.matched) {
                logStep("Match success");
                await finish({
                  success: true,
                  user: authResult.payload.user || matchPayload.user,
                  distance: Number(matchPayload.distance ?? 0),
                  livenessScore,
                });
                return;
              }

              logStep("Match failed");
              await finish({
                success: false,
                user: authResult.payload.user || matchPayload.user,
                distance: Number(matchPayload.distance ?? 1),
                livenessScore,
                message: authResult.payload.error || "Authentication failed.",
              });
              return;
            }

            state.lastFaceCenter = center;
            state.lastFaceArea = area;
          }
        } catch (err) {
          await fail(err);
          return;
        } finally {
          state.frameBusy = false;
        }
      }

      state.frameLoopHandle = requestAnimationFrame(tick);
    };

    state.frameLoopHandle = requestAnimationFrame(tick);
  });
}

async function startSession(aadhaar) {
  setStatus("Creating session...", "loading", true);
  const { res, payload } = await fetchJson("/api/session/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ aadhaar }),
  });
  if (!res.ok || !payload.ok) {
    throw new Error(payload.error || "Unable to create session.");
  }

  state.sessionId = payload.session_id;
  state.aadhaar = aadhaar;
  generateCaptcha(6, String(payload.captcha || "").toUpperCase());
  state.serverPubPem = payload.server_public_key;
  state.signingPubPem = payload.signing_public_key || "";
  state.hkdfSaltB64 = payload.hkdf_salt;
  state.attemptsLeft = 3;

  showCaptchaSection(true);
  el.captchaQuestion.textContent = "Enter CAPTCHA";
  drawCaptcha(state.captchaText);
  el.captchaAnswer.value = "";
  setStatus("CAPTCHA generated. Enter CAPTCHA and click Face Authentication.", "info", false);
  logStep("Session created");
}

async function refreshCaptcha() {
  if (!state.sessionId) {
    const aadhaar = el.aadhaar.value.trim();
    if (!validateAadhaarInput(aadhaar)) {
      throw new Error("Enter valid 12-digit Aadhaar before refreshing CAPTCHA.");
    }
    await startSession(aadhaar);
    return;
  }
  const { res, payload } = await fetchJson("/api/captcha/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id: state.sessionId }),
  });
  if (!res.ok || !payload.ok) {
    throw new Error(payload.error || "Failed to refresh CAPTCHA.");
  }
  generateCaptcha(6, String(payload.captcha || "").toUpperCase());
  el.captchaQuestion.textContent = "Enter CAPTCHA";
  drawCaptcha(state.captchaText);
  el.captchaAnswer.value = "";
  setStatus("CAPTCHA refreshed.", "info", false);
}

async function validateCaptcha(answer) {
  const userAnswer = String(answer || "").trim().toUpperCase();
  const expected = String(state.captchaText || "").toUpperCase();
  if (!userAnswer || userAnswer !== expected) {
    setStatus("Invalid CAPTCHA", "error", false);
    await refreshCaptcha();
    throw new Error("Invalid CAPTCHA");
  }

  const { res, payload } = await fetchJson("/api/captcha/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id: state.sessionId, answer: userAnswer }),
  });
  if (!res.ok || !payload.ok) {
    setStatus("Invalid CAPTCHA", "error", false);
    await refreshCaptcha();
    throw new Error(payload.error || "Invalid CAPTCHA");
  }
  logStep("CAPTCHA passed");
  return true;
}

async function fetchKeyPacket() {
  state.ecdhKeys = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const clientPublicPem = await exportPublicPem(state.ecdhKeys.publicKey);
  const { res, payload } = await fetchJson("/api/get-key", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id: state.sessionId, client_public_key: clientPublicPem }),
  });
  if (!res.ok || !payload.ok) {
    throw new Error(payload.error || "Unable to fetch decryption key.");
  }
  state.sessionKey = await deriveSessionKey(state.ecdhKeys.privateKey, state.serverPubPem, state.hkdfSaltB64);
  const plain = await decryptGcm(payload.packet.ciphertext, payload.packet.iv, state.sessionKey);
  const keyPacket = JSON.parse(new TextDecoder().decode(plain));
  return { keyPacket, payload };
}

async function openDecryptionKeyPopup() {
  const { keyPacket, payload } = await fetchKeyPacket();
  state.expectedPasskey = String(keyPacket.passkey || "");
  if (!state.expectedPasskey) throw new Error("Decryption key packet missing passkey.");

  el.deliveredPasskey.textContent = payload.demo_note ? state.expectedPasskey : "******";
  el.passkeyInput.value = state.expectedPasskey;
  el.passkeyInput.disabled = false;
  el.passkeyBtn.disabled = false;
  state.attemptsLeft = 3;
  startKeyTimer();
  openPopup(el.passkeyPanel);
  setTimeout(() => el.passkeyInput.focus(), 40);
  setStatus("Key received. Confirm within 30 seconds.", "success", false);
}

async function confirmKey() {
  if (state.blocked) return;
  if (state.countdown <= 0) {
    throw new Error("Key expired. Restart session.");
  }
  const enteredKey = el.passkeyInput.value.trim();
  if (!enteredKey) {
    throw new Error("Enter decryption key.");
  }

  const { res, payload } = await fetchJson("/verify-key", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id: state.sessionId, passkey: enteredKey }),
  });

  if (!res.ok || !payload.ok) {
    if (typeof payload.remaining_attempts === "number") {
      state.attemptsLeft = payload.remaining_attempts;
      updateAttemptTimerText();
    }
    if (payload.locked || state.attemptsLeft <= 0) {
      blockUserAsBot("3 incorrect attempts. User marked as BOT and blocked.");
      return;
    }
    throw new Error(payload.error || "Invalid key.");
  }

  stopKeyTimer();
  closePopup(el.passkeyPanel);
  logStep("Key verified");

  setStatus("Key verified. Loading secure model...", "loading", true);
  await loadSecureModelOnce();
  setStatus("Secure model loaded. Starting camera...", "loading", true);

  const authResult = await runCameraLivenessAndMatch();
  if (authResult.success) {
    const userName = authResult.user?.name || "UIDAI User";
    const aadhaarMasked = authResult.user?.aadhaar || state.aadhaar;
    setStatus(
      `Authentication Successful | ${userName} (${aadhaarMasked}) | distance=${authResult.distance.toFixed(3)}`,
      "success",
      false
    );
  } else {
    setStatus(authResult.message || "Authentication Failed", "error", false);
  }
}

async function startFullFlow() {
  if (state.blocked) {
    throw new Error("User is blocked.");
  }
  const aadhaar = el.aadhaar.value.trim();
  if (!validateAadhaarInput(aadhaar)) {
    throw new Error("Enter valid 12-digit Aadhaar.");
  }

  if (!state.sessionId || state.aadhaar !== aadhaar) {
    await startSession(aadhaar);
    return;
  }

  const answer = el.captchaAnswer.value.trim().toUpperCase();
  if (!answer) {
    throw new Error("Enter CAPTCHA.");
  }

  setStatus("Verifying CAPTCHA...", "loading", true);
  await validateCaptcha(answer);
  await openDecryptionKeyPopup();
}

el.authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    el.startBtn.disabled = true;
    await startFullFlow();
  } catch (err) {
    setStatus(err.message, "error", false);
  } finally {
    if (!state.blocked) {
      el.startBtn.disabled = false;
    }
  }
});

el.captchaRefreshBtn.addEventListener("click", async () => {
  try {
    if (state.blocked) return;
    setStatus("Refreshing CAPTCHA...", "loading", true);
    await refreshCaptcha();
  } catch (err) {
    setStatus(err.message, "error", false);
  }
});

el.captchaAudioBtn.addEventListener("click", () => {
  playCaptchaAudio();
});

el.passkeyBtn.addEventListener("click", async () => {
  try {
    el.passkeyBtn.disabled = true;
    await confirmKey();
  } catch (err) {
    setStatus(err.message, "error", false);
  } finally {
    if (!state.blocked && state.countdown > 0) {
      el.passkeyBtn.disabled = false;
    }
  }
});

window.addEventListener("beforeunload", () => {
  stopKeyTimer();
  stopCameraStream();
});

showCaptchaSection(false);
setStatus("Enter Aadhaar and solve CAPTCHA.", "info", false);
logStep("Minimal Aadhaar entry screen ready");
