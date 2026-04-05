const API_BASES = window.location.port === "5500"
  ? ["http://127.0.0.1:5000", "http://localhost:5000", "http://127.0.0.1:8000", "http://localhost:8000"]
  : [window.location.origin];

let activeApiBase = API_BASES[0];
const PROD_MODE = window.__UIDAI_PROD__ === true || window.__UIDAI_PROD__ === "true";
const DEBUG_FLOW_LOGS = !PROD_MODE;

const state = {
  sessionId: null,
  aadhaar: "",
  captchaText: "",
  captchaVerified: false,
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
  keyExpirySeconds: 30,
  attemptsLeft: 3,
  countdown: 30,
  timerHandle: null,
  stream: null,
  frameLoopHandle: null,
  frameBusy: false,
  faceModelsReady: false,
  faceModelsLoadPromise: null,
  eyeState: "open",
  closedEyeFrames: 0,
  missedLandmarkFrames: 0,
  lastRawEAR: 0,
  lastSmoothEAR: 0,
  blinkCount: 0,
  continuousFaceFrames: 0,
  unstableFaceFrames: 0,
  livenessVerified: false,
  spoofDetected: false,
  stillFrameCount: 0,
  lastFaceCenter: null,
  lastFaceArea: 0,
  strongFaceFrameStreak: 0,
  earHistory: [],
  openEarBaseline: 0,
  earMin: 999,
  earMax: 0,
  lastBlinkAt: 0,
  lastMovementAt: 0,
  lastEarLogAt: 0,
  spoofRiskFrames: 0,
  spoofSafeFrames: 0,
  highMotionFrames: 0,
  currentMotion: 0,
  currentAreaDelta: 0,
  movementDetected: false,
  stablePresenceDetected: false,
  stableSinceTs: 0,
  faceStableSinceTs: 0,
  movementReferenceX: null,
  movementDirection: "none",
  directionalMoveFrames: 0,
  authInProgress: false,
  blocked: false,
  backendFaceMatchSupported: true,
  referenceDescriptors: [],
  referenceDescriptorsAadhaar: "",
  instructionPanel: null,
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
const BLINK_TARGET = 3;
const LIVENESS_TIMEOUT_MS = 45000;
const EAR_SMOOTHING_WINDOW = 3;
const BLINK_COOLDOWN_MS = 600;
const BLINK_MIN_CLOSED_FRAMES = 1;
const MIN_VALID_EAR_RANGE = 0.01;
const MIN_BLINK_EAR_DROP = 0.012;
const BLINK_MAX_MOTION_FOR_COUNT = 0.03;
const BLINK_MAX_AREA_DELTA_FOR_COUNT = 0.09;
const MAX_EYE_EAR_DIFF = 0.11;
const POSE_SKEW_MOTION_MIN = 0.015;
const MIN_TRACKING_CONFIDENCE = 0.4;
const EAR_MIN_CONFIDENCE = 0.12;
const MAX_MISSED_FRAMES_BEFORE_RESET = 5;
const EAR_BASELINE_ALPHA = 0.05;
const EAR_CLOSE_RATIO = 0.78;
const EAR_OPEN_RATIO = 0.92;
const HEAD_MOVEMENT_THRESHOLD = 0.05;
const STABLE_PRESENCE_CONFIDENCE = 0.85;
const STABLE_PRESENCE_MS = 3500;
const STABLE_MOTION_THRESHOLD = 0.0035;
const STABLE_AREA_DELTA_THRESHOLD = 0.012;
const MIN_LIVENESS_RUNTIME_MS = 4000;
const FACE_STABILITY_REQUIRED_MS = 1000;
const MOVEMENT_DEBOUNCE_MS = 700;
const MAX_STABLE_MOTION = 0.02;
const MAX_STABLE_AREA_DELTA = 0.05;
const MAX_UNSTABLE_FRAMES = 10;
const MIN_FACE_AREA_RATIO = 0.09;
const MAX_FACE_CENTER_OFFSET_X = 0.22;
const MAX_FACE_CENTER_OFFSET_Y = 0.26;
const SPOOF_RISK_TRIGGER_FRAMES = 12;
const SPOOF_RISK_HARD_FAIL_FRAMES = 18;
const SPOOF_SAFE_CLEAR_FRAMES = 15;
const SPOOF_MOTION_THRESHOLD = 0.035;
const SPOOF_AREA_DELTA_THRESHOLD = 0.08;
const SPOOF_MOTION_TRIGGER_FRAMES = 4;
const MODEL_SEPARATOR = "\n__UIDAI_SECURE_MODEL_PAYLOAD__\n";
const MODEL_CACHE_DB_NAME = "uidai-secure-model-cache-v2";
const MODEL_CACHE_STORE_NAME = "encrypted_models";

function logStep(message) {
  if (!DEBUG_FLOW_LOGS) return;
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

function ensureInstructionPanel() {
  if (state.instructionPanel && state.instructionPanel.isConnected) {
    return state.instructionPanel;
  }

  const panel = document.createElement("section");
  panel.id = "instruction-panel";
  panel.className = "hidden";
  panel.style.maxWidth = "760px";
  panel.style.width = "calc(100vw - 32px)";
  panel.style.background = "#ffffff";
  panel.style.borderRadius = "16px";
  panel.style.boxShadow = "0 20px 45px rgba(0,0,0,0.2)";
  panel.style.padding = "24px";
  panel.style.color = "#12314f";
  panel.style.border = "1px solid #dbe7f6";

  panel.innerHTML = `
    <div style="font-size:13px;letter-spacing:0.08em;font-weight:700;color:#496a8a;text-transform:uppercase;">Secure Verification Guidance</div>
    <h3 style="margin:8px 0 16px 0;font-size:32px;line-height:1.2;color:#0f2c4b;">Before You Start Face Verification</h3>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;">
      <div style="background:#f7fbff;border:1px solid #dbe7f6;border-radius:12px;padding:14px;">
        <div style="font-weight:700;margin-bottom:8px;">Face Instructions</div>
        <ul style="margin:0;padding-left:18px;line-height:1.6;">
          <li>Sit in a well-lit environment</li>
          <li>Keep face centered and visible</li>
          <li>Look straight at the camera, without any movement</li>
          <li>Only one face in frame</li>
        </ul>
      </div>
      <div style="background:#f7fbff;border:1px solid #dbe7f6;border-radius:12px;padding:14px;">
        <div style="font-weight:700;margin-bottom:8px;">Do's and Don'ts</div>
        <div style="font-weight:700;color:#1a7f3b;">Do</div>
        <ul style="margin:4px 0 8px 0;padding-left:18px;line-height:1.5;">
          <li>Keep camera ON</li>
          <li>Stay in frame</li>
          <li>Ensure proper lighting</li>
        </ul>
        <div style="font-weight:700;color:#b1322f;">Don't</div>
        <ul style="margin:4px 0 0 0;padding-left:18px;line-height:1.5;">
          <li>No sunglasses/mask</li>
          <li>No multiple faces</li>
          <li>No photo/video spoof</li>
        </ul>
      </div>
      <div style="background:#f7fbff;border:1px solid #dbe7f6;border-radius:12px;padding:14px;">
        <div style="font-weight:700;margin-bottom:8px;">Action Guidance</div>
        <ul style="margin:0;padding-left:18px;line-height:1.6;">
          <li>Blink your eyes 3 times</li>
          <li>Keep your face stable in frame</li>
        </ul>
      </div>
    </div>
    <button type="button" data-start-verification style="margin-top:18px;width:100%;height:52px;border:0;border-radius:10px;background:#47a84f;color:#fff;font-size:22px;font-weight:700;cursor:pointer;">
      Start Verification
    </button>
  `;

  document.body.appendChild(panel);
  state.instructionPanel = panel;
  return panel;
}

function showInstructionScreen() {
  return new Promise((resolve) => {
    const panel = ensureInstructionPanel();
    const startBtn = panel.querySelector("[data-start-verification]");
    const onStart = () => {
      closePopup(panel);
      resolve(true);
    };
    startBtn.addEventListener("click", onStart, { once: true });
    openPopup(panel);
  });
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

async function decryptGcmBytes(cipherBytes, ivB64, key, aadText = "") {
  const algo = { name: "AES-GCM", iv: b64ToU8(ivB64) };
  if (aadText) {
    algo.additionalData = new TextEncoder().encode(aadText);
  }
  return crypto.subtle.decrypt(algo, key, cipherBytes);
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

function getEAR(eye) {
  if (!eye || eye.length < 6) return 0;
  const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
  const horizontal = 2.0 * dist(eye[0], eye[3]);
  if (!horizontal) return 0;
  return (dist(eye[1], eye[5]) + dist(eye[2], eye[4])) / horizontal;
}

function updateBlinkUI(count) {
  updateCameraStatusUI({ blinkCount: count });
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

function resetBlinkTrackingState() {
  state.eyeState = "open";
  state.closedEyeFrames = 0;
  state.openEarBaseline = 0;
  state.earMin = 999;
  state.earMax = 0;
  state.lastRawEAR = 0;
  state.lastSmoothEAR = 0;
  state.earHistory = [];
}

function markMissedLivenessFrame(reason) {
  state.missedLandmarkFrames += 1;
  if (state.missedLandmarkFrames >= MAX_MISSED_FRAMES_BEFORE_RESET) {
    // Keep blink state intact during temporary landmark dropouts.
    logStep(`missed frames=${state.missedLandmarkFrames} reason=${reason || "unknown"}`);
    state.missedLandmarkFrames = MAX_MISSED_FRAMES_BEFORE_RESET;
  }
}

function clearMissedLivenessFrames() {
  state.missedLandmarkFrames = 0;
}

function detectBlink(landmarks, confidence = 0) {
  // Stop counting extra blinks after target is reached.
  if (state.blinkCount >= BLINK_TARGET) {
    return {
      valid: true,
      rawEAR: state.lastRawEAR || 0,
      smoothedEAR: state.lastSmoothEAR || 0,
      phase: state.eyeState,
      blinkDetected: false,
      reason: "target_reached",
    };
  }

  // Keep blink detection tolerant: ignore only very low-confidence/no-landmark frames.
  if (!landmarks || (Number.isFinite(confidence) && confidence < EAR_MIN_CONFIDENCE)) {
    markMissedLivenessFrame("low-confidence-or-missing-landmarks");
    return {
      valid: false,
      rawEAR: state.lastRawEAR || 0,
      smoothedEAR: state.lastSmoothEAR || 0,
      phase: state.eyeState,
      blinkDetected: false,
      reason: "ear_skipped_low_confidence",
    };
  }

  const leftEye = landmarks.getLeftEye();
  const rightEye = landmarks.getRightEye();
  const leftEAR = getEAR(leftEye);
  const rightEAR = getEAR(rightEye);
  const rawEAR = (leftEAR + rightEAR) / 2;
  const eyeEarDiff = Math.abs(leftEAR - rightEAR);
  const poseSkewed = eyeEarDiff > MAX_EYE_EAR_DIFF && state.currentMotion >= POSE_SKEW_MOTION_MIN;

  if (!Number.isFinite(rawEAR) || rawEAR <= 0.05 || rawEAR >= 0.6) {
    markMissedLivenessFrame("invalid-ear");
    return {
      valid: false,
      rawEAR: state.lastRawEAR || 0,
      smoothedEAR: state.lastSmoothEAR || 0,
      phase: state.eyeState,
      blinkDetected: false,
      reason: "ear_invalid",
    };
  }

  clearMissedLivenessFrames();
  const smoothedEAR = pushEarAndGetSmoothed(rawEAR);
  if (!Number.isFinite(smoothedEAR)) {
    return {
      valid: false,
      rawEAR,
      smoothedEAR: 0,
      phase: state.eyeState,
      blinkDetected: false,
      reason: "ear_smoothing_unavailable",
    };
  }

  state.lastRawEAR = rawEAR;
  state.lastSmoothEAR = smoothedEAR;
  const now = Date.now();
  const prevState = state.eyeState;

  // Dynamic per-user EAR calibration with drift, so stale outliers do not lock thresholds.
  if (!Number.isFinite(state.earMin) || state.earMin >= 999) {
    state.earMin = rawEAR;
  } else if (rawEAR < state.earMin) {
    state.earMin = rawEAR;
  } else {
    state.earMin = state.earMin * 0.98 + rawEAR * 0.02;
  }

  if (!Number.isFinite(state.earMax) || state.earMax <= 0) {
    state.earMax = rawEAR;
  } else if (rawEAR > state.earMax) {
    state.earMax = rawEAR;
  } else {
    state.earMax = state.earMax * 0.98 + rawEAR * 0.02;
  }

  if (state.earMax < state.earMin) {
    const mid = (state.earMax + state.earMin) / 2;
    state.earMin = mid - 0.005;
    state.earMax = mid + 0.005;
  }

  const range = state.earMax - state.earMin;
  if (!Number.isFinite(state.openEarBaseline) || state.openEarBaseline <= 0) {
    state.openEarBaseline = rawEAR;
  } else if (state.eyeState === "open" && rawEAR > state.openEarBaseline * 0.72) {
    state.openEarBaseline =
      state.openEarBaseline * (1 - EAR_BASELINE_ALPHA) + rawEAR * EAR_BASELINE_ALPHA;
  }

  const baselineCloseThreshold = Math.max(0.14, state.openEarBaseline * 0.86);
  const baselineOpenThreshold = Math.max(baselineCloseThreshold + 0.012, state.openEarBaseline * 0.95);
  let closeThreshold = baselineCloseThreshold;
  let openThreshold = baselineOpenThreshold;
  let thresholdMode = "baseline";

  if (range >= MIN_VALID_EAR_RANGE) {
    const rangeCloseThreshold = state.earMin + range * 0.35;
    const rangeOpenThreshold = state.earMin + range * 0.65;
    closeThreshold = Math.max(baselineCloseThreshold, rangeCloseThreshold);
    openThreshold = Math.min(baselineOpenThreshold, rangeOpenThreshold);
    if (openThreshold <= closeThreshold + 0.01) {
      openThreshold = closeThreshold + 0.01;
    }
    thresholdMode = "hybrid";
  }

  const isClosedSignal = rawEAR < closeThreshold;
  const isOpenSignal = rawEAR > openThreshold;
  const baseline = state.openEarBaseline;
  const earDrop = Math.max(state.earMax, state.openEarBaseline) - rawEAR;
  let blinkDetected = false;

  if (DEBUG_FLOW_LOGS && now - state.lastEarLogAt > 1000) {
    state.lastEarLogAt = now;
    logStep(
      `blink-debug mode=${thresholdMode} raw=${rawEAR.toFixed(3)} smooth=${smoothedEAR.toFixed(3)} base=${state.openEarBaseline.toFixed(3)} min=${state.earMin.toFixed(3)} max=${state.earMax.toFixed(3)} close_th=${closeThreshold.toFixed(3)} open_th=${openThreshold.toFixed(3)} eye_diff=${eyeEarDiff.toFixed(3)} state=${state.eyeState} closed=${isClosedSignal} open=${isOpenSignal}`
    );
  }

  if (poseSkewed) {
    // During strong yaw (left/right turn), EAR of one eye distorts heavily.
    // Do not treat this as blink activity.
    state.closedEyeFrames = 0;
    state.eyeState = "open";
  } else if (isClosedSignal) {
    state.closedEyeFrames += 1;
    state.eyeState = "closing";
  } else if (isOpenSignal) {
    const motionStableForBlink =
      state.currentMotion <= BLINK_MAX_MOTION_FOR_COUNT &&
      state.currentAreaDelta <= BLINK_MAX_AREA_DELTA_FOR_COUNT;
    const strongBlink =
      state.closedEyeFrames >= BLINK_MIN_CLOSED_FRAMES &&
      earDrop >= MIN_BLINK_EAR_DROP &&
      motionStableForBlink;
    if (
      strongBlink &&
      now - state.lastBlinkAt > BLINK_COOLDOWN_MS
    ) {
      state.blinkCount += 1;
      state.lastBlinkAt = now;
      state.eyeState = "open";
      blinkDetected = true;
      updateBlinkUI(state.blinkCount);
      logStep(
        `Blink detected: count=${state.blinkCount} drop=${earDrop.toFixed(3)} closed_frames=${state.closedEyeFrames} motion=${state.currentMotion.toFixed(4)} area_delta=${state.currentAreaDelta.toFixed(4)}`
      );
    } else if (isOpenSignal) {
      state.eyeState = "open";
    }
    state.closedEyeFrames = 0;
  } else if (state.eyeState === "closing") {
    // Mid-zone frame (between close/open thresholds): keep closing state to avoid one-frame noise resets.
    state.closedEyeFrames = Math.max(1, state.closedEyeFrames);
  }

  if (DEBUG_FLOW_LOGS && prevState !== state.eyeState) {
    logStep(`blink-state ${prevState} -> ${state.eyeState}`);
  }

  return {
    valid: true,
    rawEAR,
    smoothedEAR,
    earDrop,
    phase: state.eyeState,
    blinkDetected,
    thresholds: { close: closeThreshold, open: openThreshold, baseline },
    reason: "ok",
  };
}

function detectHeadTurn(centerX, frameWidth) {
  if (!Number.isFinite(centerX) || !Number.isFinite(frameWidth) || frameWidth <= 0) {
    return { moved: false, deltaX: 0, direction: "none", reason: "invalid" };
  }

  if (state.blinkCount < BLINK_TARGET) {
    state.movementDetected = false;
    state.movementDirection = "none";
    state.directionalMoveFrames = 0;
    state.movementReferenceX = null;
    return { moved: false, deltaX: 0, direction: "none", reason: "waiting_blink" };
  }

  if (state.movementDetected) {
    return {
      moved: true,
      deltaX: 0,
      direction: state.movementDirection,
      reason: "ok",
    };
  }

  const normalizedX = centerX / frameWidth;
  if (state.movementReferenceX == null) {
    state.movementReferenceX = normalizedX;
    state.directionalMoveFrames = 0;
    state.movementDirection = "none";
    return {
      moved: false,
      deltaX: 0,
      signedDelta: 0,
      direction: "none",
      reason: "calibrating",
    };
  }

  const delta = normalizedX - state.movementReferenceX;
  const absDelta = Math.abs(delta);
  const direction = delta > 0 ? "right" : "left";

  if (absDelta > 0.06) {
    if (state.movementDirection === direction) {
      state.directionalMoveFrames += 1;
    } else {
      state.movementDirection = direction;
      state.directionalMoveFrames = 1;
    }

    if (state.directionalMoveFrames >= 3) {
      state.movementDetected = true;
      state.lastMovementAt = Date.now();
      state.movementReferenceX = null;
      logStep(`Head movement confirmed: ${direction}`);
    }
  }

  return {
    moved: state.movementDetected,
    deltaX: absDelta,
    signedDelta: delta,
    direction: state.movementDirection,
    reason: state.movementDetected ? "ok" : "waiting_movement",
  };
}

function sigmoid(x) {
  return 1 / (1 + Math.exp(-x));
}

function inferLivenessScoreFromManifest(features, manifest) {
  const model = manifest?.liveness_model;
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

const runtimeAdapter = {
  runtime: "tfjs-manifest-v1",
  loaded: false,
  manifest: null,
  version: null,
  async loadModel(manifest, plainBuffer) {
    if (!manifest || typeof manifest !== "object") {
      throw new Error("Runtime load failed: invalid secure model manifest.");
    }
    if (!(plainBuffer instanceof ArrayBuffer) || plainBuffer.byteLength < 5_000_000) {
      throw new Error("Runtime load failed: invalid decrypted model buffer.");
    }
    this.manifest = manifest;
    this.version = manifest.version || "unknown";
    this.loaded = true;
    return { runtime: this.runtime, version: this.version };
  },
  infer(features) {
    if (!this.loaded) {
      throw new Error("Runtime not loaded.");
    }
    return inferLivenessScoreFromManifest(features, this.manifest);
  },
};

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
  const dbNames = ["uidai-model-cache", "uidai-secure-model-cache", "tfjs-models", MODEL_CACHE_DB_NAME];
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

function openModelCacheDb() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) {
      reject(new Error("IndexedDB is not available in this browser."));
      return;
    }
    const req = indexedDB.open(MODEL_CACHE_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(MODEL_CACHE_STORE_NAME)) {
        const store = db.createObjectStore(MODEL_CACHE_STORE_NAME, { keyPath: "model_id" });
        store.createIndex("updated_at", "updated_at", { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Failed to open model cache DB."));
  });
}

async function getCachedEncryptedModel(modelId) {
  try {
    const db = await openModelCacheDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(MODEL_CACHE_STORE_NAME, "readonly");
      const store = tx.objectStore(MODEL_CACHE_STORE_NAME);
      const req = store.get(modelId);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error || new Error("Unable to read encrypted model cache."));
      tx.oncomplete = () => db.close();
    });
  } catch (error) {
    logStep(`Encrypted cache read failed: ${error.message}`);
    return null;
  }
}

async function putCachedEncryptedModel(record) {
  const db = await openModelCacheDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(MODEL_CACHE_STORE_NAME, "readwrite");
    const store = tx.objectStore(MODEL_CACHE_STORE_NAME);
    store.put(record);
    tx.oncomplete = () => {
      db.close();
      resolve(true);
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error || new Error("Unable to write encrypted model cache."));
    };
  });
}

async function deleteCachedEncryptedModel(modelId) {
  const db = await openModelCacheDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(MODEL_CACHE_STORE_NAME, "readwrite");
    const store = tx.objectStore(MODEL_CACHE_STORE_NAME);
    store.delete(modelId);
    tx.oncomplete = () => {
      db.close();
      resolve(true);
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error || new Error("Unable to delete encrypted model cache."));
    };
  });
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
    const url = `${base}${path}`;
    try {
      logStep(`API request: ${url}`);
      const res = await fetch(url, options);
      const rawText = await res.text();
      const preview = (rawText || "").slice(0, 220).replace(/\s+/g, " ").trim();
      logStep(`API response: ${res.status} ${res.statusText} from ${url}`);
      if (preview) {
        logStep(`API raw: ${preview}`);
      }

      let payload = {};
      if (rawText) {
        try {
          payload = JSON.parse(rawText);
        } catch (parseError) {
          if (!res.ok) {
            payload = {
              ok: false,
              error: `Non-JSON API response (${res.status})`,
              raw_preview: preview,
              status: res.status,
            };
            activeApiBase = base;
            return { res, payload, rawText, url };
          }
          const nonJsonError = new Error(
            `Invalid JSON from ${url} (${res.status}). Raw response starts with: "${preview || "empty"}"`
          );
          nonJsonError.cause = parseError;
          throw nonJsonError;
        }
      }

      activeApiBase = base;
      return { res, payload, rawText, url };
    } catch (err) {
      lastErr = err;
      logStep(`API failed at ${url}: ${err.message}`);
    }
  }
  throw new Error(`Backend not reachable. ${lastErr ? lastErr.message : ""}`);
}

async function fetchBinary(path, options = {}) {
  let lastErr = null;
  for (const base of API_BASES) {
    const url = `${base}${path}`;
    try {
      logStep(`Binary request: ${url}`);
      const res = await fetch(url, options);
      logStep(`Binary response: ${res.status} ${res.statusText} from ${url}`);
      activeApiBase = base;
      return res;
    } catch (err) {
      lastErr = err;
      logStep(`Binary failed at ${url}: ${err.message}`);
    }
  }
  throw new Error(`Binary backend fetch failed. ${lastErr ? lastErr.message : ""}`);
}

function loadExternalScript(src) {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[data-dynamic-src="${src}"]`);
    if (existing) {
      existing.addEventListener("load", () => resolve(true), { once: true });
      existing.addEventListener("error", () => reject(new Error(`Script failed: ${src}`)), { once: true });
      return;
    }
    const script = document.createElement("script");
    script.src = src;
    script.async = true;
    script.defer = true;
    script.dataset.dynamicSrc = src;
    script.onload = () => resolve(true);
    script.onerror = () => reject(new Error(`Script failed: ${src}`));
    document.head.appendChild(script);
  });
}

async function ensureFaceApiLibraryLoaded() {
  if (window.faceapi) return;
  const cdnCandidates = [
    "https://cdn.jsdelivr.net/npm/face-api.js@0.22.2/dist/face-api.min.js",
    "https://unpkg.com/face-api.js@0.22.2/dist/face-api.min.js",
  ];
  let lastError = null;
  for (const src of cdnCandidates) {
    try {
      await loadExternalScript(src);
      if (window.faceapi) {
        logStep(`face-api.js loaded from ${src}`);
        return;
      }
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(`face-api.js failed to load. ${lastError ? lastError.message : ""}`.trim());
}

async function validateFaceVerificationDependencies() {
  const runtimeStatusPaths = ["/api/runtime/status", "/api/runtime-status", "/runtime-status", "/health"];
  let lastError = null;

  for (const path of runtimeStatusPaths) {
    try {
      const { res, payload } = await fetchJson(path);
      if (!res.ok) {
        const msg = payload?.error || `Runtime status request failed (${res.status})`;
        lastError = new Error(msg);
        logStep(`Runtime status fallback: ${path} -> ${msg}`);
        continue;
      }

      // If this endpoint reports dependency health, enforce it.
      if (typeof payload.face_verification_ready === "boolean" && !payload.face_verification_ready) {
        const missing = Array.isArray(payload.missing_dependencies) ? payload.missing_dependencies.join(", ") : "unknown";
        state.backendFaceMatchSupported = false;
        logStep(`Backend face verification unavailable (${missing}). Using browser fallback.`);
        return;
      }

      // Accept either explicit {ok:true} or {status:"ok"} style contracts.
      if (payload.ok === true || payload.status === "ok") {
        state.backendFaceMatchSupported = true;
        logStep(`Runtime status validated via ${path}`);
        return;
      }

      lastError = new Error(payload?.error || `Unexpected runtime status payload from ${path}`);
    } catch (error) {
      lastError = error;
      logStep(`Runtime status check failed at ${path}: ${error.message}`);
    }
  }

  throw new Error(lastError?.message || "Unable to validate runtime dependencies.");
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
  state.captchaVerified = false;
  state.serverPubPem = "";
  state.signingPubPem = "";
  state.hkdfSaltB64 = "";
  state.ecdhKeys = null;
  state.sessionKey = null;
  state.expectedPasskey = "";
  state.keyExpirySeconds = 30;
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

function startKeyTimer(expirySeconds = state.keyExpirySeconds || 30) {
  stopKeyTimer();
  state.countdown = Math.max(10, Number(expirySeconds) || 30);
  updateAttemptTimerText();
  state.timerHandle = setInterval(() => {
    state.countdown -= 1;
    updateAttemptTimerText();
    if (state.countdown <= 0) {
      stopKeyTimer();
      el.passkeyInput.disabled = true;
      el.passkeyBtn.disabled = true;
      state.expectedPasskey = "";
      state.sessionKey = null;
      setStatus("Key entry timed out. Session still active. Request a new key.", "error", false);
      closePopup(el.passkeyPanel);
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
  state.closedEyeFrames = 0;
  state.missedLandmarkFrames = 0;
  state.lastRawEAR = 0;
  state.lastSmoothEAR = 0;
  state.blinkCount = 0;
  state.continuousFaceFrames = 0;
  state.unstableFaceFrames = 0;
  state.livenessVerified = false;
  state.spoofDetected = false;
  state.stillFrameCount = 0;
  state.lastFaceCenter = null;
  state.lastFaceArea = 0;
  state.strongFaceFrameStreak = 0;
  state.earHistory = [];
  state.openEarBaseline = 0;
  state.earMin = 999;
  state.earMax = 0;
  state.lastBlinkAt = 0;
  state.lastMovementAt = 0;
  state.lastEarLogAt = 0;
  state.spoofRiskFrames = 0;
  state.spoofSafeFrames = 0;
  state.highMotionFrames = 0;
  state.currentMotion = 0;
  state.currentAreaDelta = 0;
  state.movementDetected = false;
  state.movementReferenceX = null;
  state.movementDirection = "none";
  state.directionalMoveFrames = 0;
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
  if (state.faceModelsLoadPromise) {
    await state.faceModelsLoadPromise;
    return;
  }

  state.faceModelsLoadPromise = (async () => {
    await ensureFaceApiLibraryLoaded();
    const modelUrl = `${activeApiBase}/models`;
    try {
      await Promise.all([
        faceapi.nets.tinyFaceDetector.loadFromUri(modelUrl),
        faceapi.nets.faceLandmark68Net.loadFromUri(modelUrl),
        // Keep recognition net preloaded so future descriptor matching can run without extra delay.
        faceapi.nets.faceRecognitionNet.loadFromUri(modelUrl),
      ]);
    } catch (error) {
      throw new Error(`Face model loading failed from ${modelUrl}: ${error.message}`);
    }
    state.faceModelsReady = true;
    logStep("Face landmark models loaded");
  })();

  try {
    await state.faceModelsLoadPromise;
  } catch (error) {
    state.faceModelsLoadPromise = null;
    throw error;
  }
}

async function loadSecureModelOnce() {
  if (state.modelLoaded && state.modelPlainBuffer) {
    logStep("Reusing already loaded secure model");
    return;
  }
  if (!state.sessionId || !state.sessionKey) {
    throw new Error("Session key missing. Restart authentication.");
  }

  logStep("Loading encrypted model metadata");
  const { res: statusRes, payload: statusPayload } = await fetchJson(
    `/api/model/status?session_id=${encodeURIComponent(state.sessionId)}`
  );
  if (!statusRes.ok || !statusPayload.ok) {
    throw new Error(statusPayload.error || "Unable to fetch model status.");
  }

  const { res: wrapRes, payload: wrapPayload } = await fetchJson(
    `/api/model/wrap-key?session_id=${encodeURIComponent(state.sessionId)}`
  );
  if (!wrapRes.ok || !wrapPayload.ok) {
    throw new Error(wrapPayload.error || "Unable to fetch wrapped model key.");
  }

  try {
    const modelId = String(statusPayload.model_id || "");
    const expectedVersion = String(statusPayload.version || "");
    const expectedHash = String(statusPayload.hash || "").toLowerCase();
    const expectedCipherHash = String(statusPayload.cipher_hash || "").toLowerCase();

    let encryptedRecord = await getCachedEncryptedModel(modelId);
    const cacheValid =
      encryptedRecord &&
      encryptedRecord.version === expectedVersion &&
      String(encryptedRecord.hash || "").toLowerCase() === expectedHash &&
      String(encryptedRecord.cipher_hash || "").toLowerCase() === expectedCipherHash &&
      encryptedRecord.model_iv &&
      encryptedRecord.cipher_bytes instanceof ArrayBuffer;

    if (cacheValid) {
      logStep(`Encrypted model cache hit version=${encryptedRecord.version}`);
    } else {
      if (encryptedRecord) {
        logStep("Encrypted model cache stale/corrupt, refetching...");
        await deleteCachedEncryptedModel(modelId);
      }

      let cipherBytes = null;
      let modelIv = "";
      try {
        const binaryRes = await fetchBinary(`/api/model/secure.bin?session_id=${encodeURIComponent(state.sessionId)}`);
        if (!binaryRes.ok) {
          throw new Error(`Binary endpoint failed (${binaryRes.status}).`);
        }
        const arrayBuffer = await binaryRes.arrayBuffer();
        cipherBytes = arrayBuffer;
        modelIv = String(binaryRes.headers.get("X-Model-IV") || "");
        if (!modelIv) {
          throw new Error("Missing model IV in secure binary headers.");
        }
        logStep(`Encrypted model downloaded via binary bytes=${arrayBuffer.byteLength}`);
      } catch (binaryError) {
        logStep(`Binary delivery fallback: ${binaryError.message}`);
        const { res: jsonRes, payload: jsonPayload } = await fetchJson(
          `/api/model/secure?session_id=${encodeURIComponent(state.sessionId)}&include_blob=1`
        );
        if (!jsonRes.ok || !jsonPayload.ok) {
          throw new Error(jsonPayload.error || "Unable to fetch secure model payload.");
        }
        cipherBytes = b64ToU8(jsonPayload.model_ciphertext).buffer;
        modelIv = String(jsonPayload.model_iv || "");
      }

      encryptedRecord = {
        model_id: modelId,
        version: expectedVersion,
        hash: expectedHash,
        cipher_hash: expectedCipherHash,
        model_iv: modelIv,
        cipher_bytes: cipherBytes,
        updated_at: Date.now(),
      };
      await putCachedEncryptedModel(encryptedRecord);
      logStep(`Encrypted model cached id=${modelId} version=${expectedVersion}`);
    }

    const cipherBytes = new Uint8Array(encryptedRecord.cipher_bytes);
    const computedCipherHash = await sha256Hex(cipherBytes.buffer);
    logStep(`Cipher hash expected=${expectedCipherHash} actual=${computedCipherHash}`);
    if (expectedCipherHash && computedCipherHash.toLowerCase() !== expectedCipherHash) {
      await deleteCachedEncryptedModel(modelId);
      throw new Error("Encrypted model hash mismatch.");
    }

    const rawContentKey = await decryptGcm(wrapPayload.wrapped_key, wrapPayload.wrap_iv, state.sessionKey, state.sessionId);
    const contentKey = await crypto.subtle.importKey("raw", rawContentKey, { name: "AES-GCM" }, false, ["decrypt"]);
    const plainBuffer = await decryptGcmBytes(cipherBytes, encryptedRecord.model_iv, contentKey);
    const plainBytes = new Uint8Array(plainBuffer);
    logStep(`Decrypted model size=${plainBytes.byteLength}`);

    if ((plainBuffer.byteLength || 0) < 5_000_000) {
      throw new Error(`Secure model size too small (${plainBuffer.byteLength} bytes).`);
    }
    if (statusPayload.size_bytes && Number(statusPayload.size_bytes) !== plainBytes.byteLength) {
      throw new Error(`Model size mismatch expected=${statusPayload.size_bytes} actual=${plainBytes.byteLength}.`);
    }

    const previewText = new TextDecoder().decode(plainBytes.subarray(0, Math.min(50, plainBytes.length)));
    logStep(`Decrypted preview="${previewText.replace(/\s+/g, " ").trim()}"`);

    const computedHash = await sha256Hex(plainBuffer);
    logStep(`Plain hash expected=${expectedHash} actual=${computedHash}`);
    if (expectedHash && computedHash.toLowerCase() !== expectedHash) {
      throw new Error("Model integrity verification failed (hash mismatch).");
    }

    if (state.signingPubPem && wrapPayload.signature) {
      if (wrapPayload.signature_format) {
        logStep(`Signature format from backend=${wrapPayload.signature_format}`);
      }
      const signatureResult = await verifyModelSignature(computedHash, wrapPayload.signature, state.signingPubPem);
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

    const runtimeLoad = await runtimeAdapter.loadModel(manifest, plainBuffer);
    state.modelPlainBuffer = plainBuffer;
    state.modelVersion = expectedVersion || runtimeLoad.version || manifest.version || "unknown";
    state.modelRuntime = runtimeLoad;
    state.modelLoaded = true;
    logStep(`Model runtime loaded=${runtimeLoad.runtime} version=${state.modelVersion} bytes=${plainBuffer.byteLength}`);
  } catch (error) {
    await clearLegacyModelCache();
    state.modelLoaded = false;
    state.modelPlainBuffer = null;
    state.modelRuntime = null;
    runtimeAdapter.loaded = false;
    runtimeAdapter.manifest = null;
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
    updateCameraStatusUI({
      blinkCount: state.blinkCount,
      livenessText: "Camera Ready",
      faceText: "Loading models...",
    });
    drawOverlay(null, "Camera ready");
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

function isMissingBackendFaceVerificationError(message) {
  const text = String(message || "").toLowerCase();
  return text.includes("face verification dependencies are missing");
}

async function loadAadhaarReferenceDescriptors(detectorOpts) {
  if (
    state.referenceDescriptorsAadhaar === state.aadhaar &&
    Array.isArray(state.referenceDescriptors) &&
    state.referenceDescriptors.length
  ) {
    return state.referenceDescriptors;
  }

  const { res, payload } = await fetchJson(
    `/api/aadhaar-images?session_id=${encodeURIComponent(state.sessionId)}&aadhaar=${encodeURIComponent(state.aadhaar)}`
  );
  if (!res.ok || !payload.ok || !Array.isArray(payload.images)) {
    throw new Error(payload?.error || "Unable to load Aadhaar reference images.");
  }

  const descriptors = [];
  for (const imagePath of payload.images) {
    const imageUrl = imagePath.startsWith("http") ? imagePath : `${activeApiBase}${imagePath}`;
    try {
      const img = await faceapi.fetchImage(imageUrl);
      const detection = await faceapi
        .detectSingleFace(img, detectorOpts)
        .withFaceLandmarks()
        .withFaceDescriptor();
      if (detection?.descriptor) {
        descriptors.push(detection.descriptor);
      }
    } catch (error) {
      logStep(`Reference descriptor skip: ${imageUrl} -> ${error.message}`);
    }
  }

  if (!descriptors.length) {
    throw new Error("No usable Aadhaar reference descriptors found.");
  }

  state.referenceDescriptors = descriptors;
  state.referenceDescriptorsAadhaar = state.aadhaar;
  logStep(`Loaded ${descriptors.length} Aadhaar reference descriptors (browser fallback).`);
  return descriptors;
}

async function callIdentityMatchWithFallback(detectorOpts) {
  try {
    const frameDataUrl = captureFrameAsDataUrl(el.cameraVideo);
    const backendResult = await callIdentityMatch(frameDataUrl);
    state.backendFaceMatchSupported = true;
    return backendResult;
  } catch (error) {
    if (!isMissingBackendFaceVerificationError(error.message)) {
      throw error;
    }

    state.backendFaceMatchSupported = false;
    logStep("Backend face verification unavailable. Switching to browser descriptor matching.");

    const references = await loadAadhaarReferenceDescriptors(detectorOpts);
    const live = await faceapi
      .detectSingleFace(el.cameraVideo, detectorOpts)
      .withFaceLandmarks()
      .withFaceDescriptor();

    if (!live?.descriptor) {
      throw new Error("Live face descriptor could not be generated.");
    }

    const distances = references.map((ref) => faceapi.euclideanDistance(ref, live.descriptor));
    const minDistance = Math.min(...distances);
    const threshold = 0.62;
    const matched = minDistance <= threshold;

    logStep(
      `Browser fallback identity match distance=${minDistance.toFixed(4)} threshold=${threshold.toFixed(2)} matched=${matched}`
    );

    return {
      ok: true,
      matched,
      distance: minDistance,
      threshold,
      compared_count: references.length,
      user: {
        name: "UIDAI User",
        aadhaar: state.aadhaar,
      },
    };
  }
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
  // Start camera first, then keep model/dependency load in parallel.
  const cameraStartPromise = openCameraModalAndStream();
  let backgroundLoadError = null;
  const backgroundInitPromise = validateFaceVerificationDependencies()
    .then(() => ensureFaceApiModelsReady())
    .then(() => {
      logStep("Background model load complete");
    })
    .catch((error) => {
      backgroundLoadError = error;
    });

  await cameraStartPromise;
  logStep("Camera ready, waiting for model dependencies...");
  setStatus("Camera ready. Loading detection models...", "info", false);

  const detectorOpts = new faceapi.TinyFaceDetectorOptions({
    inputSize: 320,
    scoreThreshold: 0.4,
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
          if (backgroundLoadError) {
            throw backgroundLoadError;
          }

          if (!state.faceModelsReady) {
            updateCameraStatusUI({
              blinkCount: state.blinkCount,
              livenessText: "Camera Ready",
              faceText: "Loading models...",
            });
            drawOverlay(null, "Camera ready - loading models");
            state.frameBusy = false;
            state.frameLoopHandle = requestAnimationFrame(tick);
            return;
          }

          const elapsed = performance.now() - startedAt;
          if (!state.livenessVerified && elapsed > LIVENESS_TIMEOUT_MS) {
            throw new Error("Liveness timeout. Please retry authentication.");
          }

          const detection = await faceapi
            .detectSingleFace(el.cameraVideo, detectorOpts)
            .withFaceLandmarks();

          if (!detection) {
            state.continuousFaceFrames = 0;
            state.faceStableSinceTs = 0;
            markMissedLivenessFrame("no-face");
            updateCameraStatusUI({
              livenessText: "Align your face in the frame",
              faceText: "No face detected",
            });
            drawOverlay(null, "Align your face in the frame");
          } else {
            const confidence = Number(detection?.detection?.score ?? 0);
            const confidenceText = confidence.toFixed(2);
            if (!state.lastFaceCenter) {
              logStep("Face detected");
            }

            const nowTs = performance.now();

            const box = detection.detection.box;
            const center = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
            const area = box.width * box.height;
            const frameWidth = Math.max(1, el.cameraOverlay.width || 640);
            const frameHeight = Math.max(1, el.cameraOverlay.height || 480);
            const faceAreaRatio = area / Math.max(1, frameWidth * frameHeight);
            const centerOffsetX = Math.abs(center.x - frameWidth / 2) / frameWidth;
            const centerOffsetY = Math.abs(center.y - frameHeight / 2) / frameHeight;
            const framingGood =
              faceAreaRatio >= MIN_FACE_AREA_RATIO &&
              centerOffsetX <= MAX_FACE_CENTER_OFFSET_X &&
              centerOffsetY <= MAX_FACE_CENTER_OFFSET_Y;

            let motion = 0;
            let areaDelta = 0;
            if (state.lastFaceCenter) {
              const diag = Math.max(1, Math.hypot(el.cameraOverlay.width, el.cameraOverlay.height));
              motion = euclideanDistance(center, state.lastFaceCenter) / diag;
              areaDelta = Math.abs(area - state.lastFaceArea) / Math.max(1, state.lastFaceArea || area);
            }
            state.currentMotion = motion;
            state.currentAreaDelta = areaDelta;

            state.continuousFaceFrames += 1;
            const stableFrame = motion <= MAX_STABLE_MOTION && areaDelta <= MAX_STABLE_AREA_DELTA;

            if (confidence >= MIN_TRACKING_CONFIDENCE && stableFrame) {
              if (!state.faceStableSinceTs) {
                state.faceStableSinceTs = nowTs;
              }
              state.unstableFaceFrames = Math.max(0, state.unstableFaceFrames - 1);
            } else {
              state.faceStableSinceTs = 0;
              if (!stableFrame) {
                state.unstableFaceFrames += 1;
              }
            }

            // Framing-based spoof telemetry.
            if (framingGood) {
              state.spoofSafeFrames = Math.min(SPOOF_SAFE_CLEAR_FRAMES, state.spoofSafeFrames + 1);
              state.spoofRiskFrames = Math.max(0, state.spoofRiskFrames - 1);
            } else {
              state.spoofSafeFrames = Math.max(0, state.spoofSafeFrames - 1);
              state.spoofRiskFrames = Math.min(SPOOF_RISK_HARD_FAIL_FRAMES, state.spoofRiskFrames + 1);
            }
            let spoofRiskHigh = state.spoofRiskFrames >= SPOOF_RISK_TRIGGER_FRAMES;

            if (state.unstableFaceFrames >= MAX_UNSTABLE_FRAMES) {
              state.unstableFaceFrames = MAX_UNSTABLE_FRAMES;
              // Strong unstable motion should raise spoof risk.
              state.spoofRiskFrames = Math.min(SPOOF_RISK_HARD_FAIL_FRAMES, state.spoofRiskFrames + 2);
              state.highMotionFrames = Math.min(SPOOF_RISK_HARD_FAIL_FRAMES, state.highMotionFrames + 1);
              logStep(
                `High face motion observed; spoof risk increased (risk=${state.spoofRiskFrames}, high_motion=${state.highMotionFrames})`
              );
            }

            const stableGateReady =
              Boolean(state.faceStableSinceTs) &&
              (nowTs - state.faceStableSinceTs >= FACE_STABILITY_REQUIRED_MS) &&
              state.continuousFaceFrames >= 10;
            const runtimeReady = elapsed >= MIN_LIVENESS_RUNTIME_MS;

            let blinkInfo = {
              valid: false,
              rawEAR: state.lastRawEAR || 0,
              smoothedEAR: state.lastSmoothEAR || 0,
              phase: state.eyeState,
              blinkDetected: false,
              reason: "no-landmarks",
            };
            if (detection.landmarks) {
              blinkInfo = detectBlink(detection.landmarks, confidence);
            } else {
              markMissedLivenessFrame("missing-landmarks");
            }
            const rawEAR = blinkInfo.rawEAR;
            const smoothEAR = blinkInfo.smoothedEAR;

            const movementInfo = detectHeadTurn(center.x, frameWidth);
            const blinkPassed = state.blinkCount >= BLINK_TARGET;
            const extremeMotionFrame =
              motion >= SPOOF_MOTION_THRESHOLD || areaDelta >= SPOOF_AREA_DELTA_THRESHOLD;

            if (extremeMotionFrame) {
              state.highMotionFrames = Math.min(SPOOF_RISK_HARD_FAIL_FRAMES, state.highMotionFrames + 1);
            } else {
              state.highMotionFrames = Math.max(0, state.highMotionFrames - 1);
            }

            if (state.highMotionFrames >= SPOOF_MOTION_TRIGGER_FRAMES) {
              state.spoofRiskFrames = Math.min(SPOOF_RISK_HARD_FAIL_FRAMES, state.spoofRiskFrames + 1);
            }

            spoofRiskHigh =
              state.spoofRiskFrames >= SPOOF_RISK_TRIGGER_FRAMES ||
              state.highMotionFrames >= SPOOF_MOTION_TRIGGER_FRAMES;

            if (
              state.spoofRiskFrames >= SPOOF_RISK_HARD_FAIL_FRAMES ||
              state.highMotionFrames >= SPOOF_RISK_HARD_FAIL_FRAMES
            ) {
              state.spoofDetected = true;
            }
            if (
              state.spoofSafeFrames >= SPOOF_SAFE_CLEAR_FRAMES &&
              !spoofRiskHigh &&
              state.highMotionFrames === 0
            ) {
              state.spoofDetected = false;
            }

            const blinkScore = Math.min(1, state.blinkCount / BLINK_TARGET);
            const livenessFeatures = {
              motion,
              area_delta: areaDelta,
              blink_score: blinkScore,
            };
            const livenessScore = runtimeAdapter.loaded
              ? runtimeAdapter.infer(livenessFeatures)
              : inferLivenessScoreFromManifest(livenessFeatures, null);

            state.livenessVerified =
              runtimeReady &&
              stableGateReady &&
              confidence >= MIN_TRACKING_CONFIDENCE &&
              blinkPassed &&
              !spoofRiskHigh &&
              !state.spoofDetected;

            if (state.livenessVerified) {
              state.spoofDetected = false;
            }

            let livenessText = "Initializing liveness...";
            if (state.livenessVerified) {
              livenessText = "Verifying...";
            } else if (state.spoofDetected || spoofRiskHigh) {
              livenessText = "Spoof suspected: keep full live face in frame";
            } else if (confidence < MIN_TRACKING_CONFIDENCE) {
              livenessText = "Align your face in the frame";
            } else if (!stableGateReady) {
              const waitMs = Math.max(0, FACE_STABILITY_REQUIRED_MS - (nowTs - state.faceStableSinceTs));
              livenessText = `Hold still... ${Math.ceil(waitMs / 100) / 10}s`;
            } else if (!runtimeReady) {
              const remainingMs = Math.max(0, MIN_LIVENESS_RUNTIME_MS - elapsed);
              if (remainingMs <= 1200) {
                livenessText = "Hold still";
              } else {
                livenessText = "Hold still";
              }
            } else if (!blinkPassed) {
              livenessText = "Please blink your eyes";
            } else {
              livenessText = "Verifying...";
            }

            if (state.spoofDetected && !state.authInProgress) {
              throw new Error("Spoof detected. Keep face stable and retry.");
            }

            updateCameraStatusUI({
              blinkCount: state.blinkCount,
              livenessText,
              faceText: `Face Detected (${confidenceText})`,
            });

            const failReasons = [];
            if (confidence < MIN_TRACKING_CONFIDENCE) failReasons.push("low_conf");
            if (!stableGateReady) failReasons.push("stability_gate");
            if (!runtimeReady) failReasons.push("runtime_gate");
            if (!blinkPassed) failReasons.push("blink_missing");
            if (spoofRiskHigh || state.spoofDetected) failReasons.push("spoof_risk");
            if (state.highMotionFrames >= SPOOF_MOTION_TRIGGER_FRAMES) failReasons.push("high_motion");
            if (!blinkInfo.valid) failReasons.push(blinkInfo.reason || "ear_invalid");

            drawOverlay(
              detection.detection,
              state.livenessVerified
                ? "Verifying..."
                : spoofRiskHigh
                ? "Spoof suspected"
                : !blinkPassed
                ? "Please blink your eyes"
                : `Face detected ${confidenceText}`
            );

            logStep(
              `frame conf=${confidenceText} ear_raw=${Number.isFinite(rawEAR) ? rawEAR.toFixed(3) : "n/a"} ear_smooth=${Number.isFinite(smoothEAR) ? smoothEAR.toFixed(3) : "n/a"} ear_drop=${Number.isFinite(blinkInfo.earDrop) ? blinkInfo.earDrop.toFixed(3) : "n/a"} close_th=${blinkInfo.thresholds?.close?.toFixed ? blinkInfo.thresholds.close.toFixed(3) : "n/a"} open_th=${blinkInfo.thresholds?.open?.toFixed ? blinkInfo.thresholds.open.toFixed(3) : "n/a"} phase=${blinkInfo.phase} blink=${state.blinkCount} motion=${motion.toFixed(4)} area_delta=${areaDelta.toFixed(4)} face_ratio=${faceAreaRatio.toFixed(3)} spoof_risk=${state.spoofRiskFrames} high_motion=${state.highMotionFrames} move_x=${Number.isFinite(movementInfo.deltaX) ? movementInfo.deltaX.toFixed(4) : "n/a"} fail=${failReasons.length ? failReasons.join("|") : "none"}`
            );

            if (state.livenessVerified && !state.authInProgress) {
              state.authInProgress = true;
              updateCameraStatusUI({ faceText: "Matching..." });
              logStep("Matching started");

              const matchPayload = await callIdentityMatchWithFallback(detectorOpts);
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

    void backgroundInitPromise;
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
  state.captchaVerified = false;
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
  logStep(`Session created id=${String(state.sessionId).slice(0, 8)}... aadhaar=${aadhaar}`);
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
  state.captchaVerified = false;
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
  state.captchaVerified = true;
  logStep("CAPTCHA passed");
  return true;
}

async function fetchKeyPacket() {
  if (!state.sessionId) {
    throw new Error("Session missing. Start again from Aadhaar.");
  }
  logStep(`Requesting key packet for session=${String(state.sessionId).slice(0, 8)}...`);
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
  state.keyExpirySeconds = Number(keyPacket.expires_in_seconds || 30);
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
  startKeyTimer(state.keyExpirySeconds);
  openPopup(el.passkeyPanel);
  setTimeout(() => el.passkeyInput.focus(), 40);
  setStatus(`Key received. Confirm within ${state.keyExpirySeconds} seconds.`, "success", false);
}

async function confirmKey() {
  if (state.blocked) return;
  if (state.countdown <= 0) {
    throw new Error("Key expired. Click Face Authentication to request a new key.");
  }
  const enteredKey = el.passkeyInput.value.trim();
  if (!enteredKey) {
    throw new Error("Enter decryption key.");
  }

  const { res, payload } = await verifyPasskeyWithFallback(enteredKey);

  if (!res.ok || !payload.ok) {
    if (typeof payload.remaining_attempts === "number") {
      state.attemptsLeft = payload.remaining_attempts;
      updateAttemptTimerText();
    }
    if (payload.code === "passkey_expired") {
      stopKeyTimer();
      closePopup(el.passkeyPanel);
      state.expectedPasskey = "";
      state.sessionKey = null;
      setStatus("Key expired. Requesting a new key...", "loading", true);
      await openDecryptionKeyPopup();
      return;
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
  setStatus("Secure model loaded. Review instructions and start verification.", "success", false);
  await showInstructionScreen();
  setStatus("Starting camera...", "loading", true);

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

async function verifyPasskeyWithFallback(enteredKey) {
  const endpoints = ["/api/passkey/verify", "/api/passkey/validate", "/verify-key"];
  let lastError = null;

  for (const endpoint of endpoints) {
    try {
      const { res, payload } = await fetchJson(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: state.sessionId, passkey: enteredKey }),
      });

      // Some older backend instances may not have this route.
      if (res.status === 404) {
        lastError = new Error(`Passkey endpoint not found: ${endpoint}`);
        continue;
      }

      logStep(`Passkey verification endpoint used: ${endpoint}`);
      return { res, payload };
    } catch (error) {
      lastError = error;
      logStep(`Passkey endpoint failed: ${endpoint} -> ${error.message}`);
    }
  }

  throw lastError || new Error("Unable to verify key with available endpoints.");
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

  if (state.captchaVerified) {
    logStep(`Reusing active session=${String(state.sessionId).slice(0, 8)}... for key step`);
    await openDecryptionKeyPopup();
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
