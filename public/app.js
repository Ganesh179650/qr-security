const video = document.getElementById("video");
const canvas = document.getElementById("canvas");
const ctx = canvas.getContext("2d", { willReadFrequently: true });

const startBtn = document.getElementById("startBtn");
const stopBtn = document.getElementById("stopBtn");
const rescanBtn = document.getElementById("rescanBtn");
const clearBtn = document.getElementById("clearBtn");
const fileInput = document.getElementById("fileInput");

const copyBtn = document.getElementById("copyBtn");
const openBtn = document.getElementById("openBtn");

const cameraStatus = document.getElementById("cameraStatus");

const alertEl = document.getElementById("alert");
const alertTitle = document.getElementById("alertTitle");
const alertBody = document.getElementById("alertBody");

const detectedTypeEl = document.getElementById("detectedType");
const riskEl = document.getElementById("risk");
const rawEl = document.getElementById("raw");
const flagsEl = document.getElementById("flags");

const installBtn = document.getElementById("installBtn");

let stream = null;
let scanning = false;
let rafId = null;
let lastResult = null;
let deferredInstallPrompt = null;

function setAlert(kind, title, body) {
  alertEl.classList.remove("alert-neutral", "alert-good", "alert-warn", "alert-bad", "alert-critical");
  alertEl.classList.add(kind);
  alertTitle.textContent = title;
  alertBody.textContent = body;
}

function setFlags(flags) {
  flagsEl.innerHTML = "";
  if (!flags || flags.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "No flags";
    flagsEl.appendChild(li);
    return;
  }

  for (const f of flags) {
    const li = document.createElement("li");
    li.textContent = f;
    flagsEl.appendChild(li);
  }
}

function looksLikeUrl(text) {
  const t = text.trim();
  if (/^(https?:|data:|javascript:|file:|ftp:)/i.test(t)) return true;
  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/.*)?$/i.test(t)) return true;
  return false;
}

function parseUrlLoose(text) {
  const t = text.trim();
  try {
    return { url: new URL(t), assumedScheme: false };
  } catch {
    if (/^[a-z0-9.-]+\.[a-z]{2,}(\/.*)?$/i.test(t)) {
      return { url: new URL(`https://${t}`), assumedScheme: true };
    }
    throw new Error("not a url");
  }
}

function isIp(hostname) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function hasNonAscii(s) {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 127) return true;
  }
  return false;
}

function analyzePayload(text) {
  const flags = [];
  let score = 0;
  let kind = "alert-neutral";
  let type = "Unknown";
  let openUrl = null;

  const t = (text || "").trim();

  if (!t) {
    return {
      type: "Empty",
      riskLevel: "Unknown",
      score: 0,
      flags: ["No data detected"],
      kind: "alert-neutral",
      openUrl: null
    };
  }

  const wifi = /^WIFI:/i.test(t);
  const upi = /^upi:\/\//i.test(t);
  const vcard = /^BEGIN:VCARD/i.test(t);

  if (upi) {
    type = "UPI Payment";
    score += 15;
    flags.push("UPI payment QR: verify payee and amount before paying");

    try {
      const u = new URL(t);
      const am = u.searchParams.get("am");
      const pa = u.searchParams.get("pa");
      const pn = u.searchParams.get("pn");

      if (pa) flags.push(`Payee (pa): ${pa}`);
      if (pn) flags.push(`Name (pn): ${pn}`);

      if (am) {
        score += 25;
        flags.push(`Includes amount (am=${am})`);
      }

      if (pa && pa.length < 6) {
        score += 10;
        flags.push("Payee address looks unusually short");
      }
    } catch {
      flags.push("UPI payload could not be parsed cleanly");
      score += 10;
    }
  } else if (wifi) {
    type = "Wi‑Fi Config";
    score += 25;
    flags.push("Wi‑Fi QR: connecting can expose device to unsafe networks");
  } else if (vcard) {
    type = "Contact (vCard)";
    score += 8;
    flags.push("vCard: verify contact details before saving");
  } else if (looksLikeUrl(t)) {
    type = "URL";
    let parsed;
    try {
      parsed = parseUrlLoose(t);
    } catch {
      parsed = null;
    }

    if (!parsed) {
      score += 25;
      flags.push("Looks like a URL but parsing failed (possible obfuscation)");
    } else {
      const u = parsed.url;
      openUrl = u.toString();

      if (parsed.assumedScheme) {
        score += 5;
        flags.push("Missing scheme; assumed https://");
      }

      const proto = u.protocol.toLowerCase();
      if (proto === "javascript:" || proto === "data:" || proto === "file:") {
        score = 100;
        flags.push(`Dangerous protocol: ${proto}`);
      } else {
        if (proto !== "https:") {
          score += 20;
          flags.push(`Not HTTPS (${proto})`);
        }

        const host = u.hostname;

        if (isIp(host)) {
          score += 25;
          flags.push("Uses IP address instead of domain");
        }

        if (host.startsWith("xn--")) {
          score += 20;
          flags.push("Punycode hostname (possible look‑alike domain)");
        }

        if (hasNonAscii(host)) {
          score += 20;
          flags.push("Non‑ASCII hostname (possible homograph attack)");
        }

        if (u.username || u.password) {
          score += 25;
          flags.push("URL contains embedded credentials");
        }

        if (u.href.includes("@") && !u.username) {
          score += 15;
          flags.push("Contains '@' (can hide real destination)");
        }

        const shorteners = new Set([
          "bit.ly",
          "tinyurl.com",
          "t.co",
          "goo.gl",
          "cutt.ly",
          "is.gd",
          "rb.gy",
          "rebrand.ly",
          "ow.ly"
        ]);
        if (shorteners.has(host.toLowerCase())) {
          score += 18;
          flags.push("URL shortener detected");
        }

        const tld = host.split(".").pop()?.toLowerCase() || "";
        const riskyTlds = new Set(["zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "work", "country"]);
        if (riskyTlds.has(tld)) {
          score += 10;
          flags.push(`Risky TLD: .${tld}`);
        }

        const suspiciousWords = [
          "login",
          "signin",
          "verify",
          "password",
          "reset",
          "bank",
          "wallet",
          "upi",
          "pay",
          "claim",
          "free",
          "gift",
          "support",
          "update",
          "security"
        ];
        const hay = (u.pathname + " " + u.search).toLowerCase();
        const hit = suspiciousWords.filter((w) => hay.includes(w));
        if (hit.length) {
          score += Math.min(20, 5 * hit.length);
          flags.push(`Suspicious keywords: ${hit.join(", ")}`);
        }

        const dangerousExt = [".apk", ".exe", ".msi", ".dmg", ".bat", ".cmd", ".ps1", ".scr", ".jar"];
        const lowerPath = u.pathname.toLowerCase();
        const extHit = dangerousExt.find((e) => lowerPath.endsWith(e));
        if (extHit) {
          score += 25;
          flags.push(`Direct download: ${extHit}`);
        }

        const len = u.href.length;
        if (len > 80) {
          score += 10;
          flags.push("Long URL (harder to inspect)");
        }
        if (len > 150) {
          score += 10;
          flags.push("Very long URL (possible tracking/obfuscation)");
        }

        if (u.search.length > 80) {
          score += 8;
          flags.push("Large query string (possible tracking/obfuscation)");
        }
      }
    }
  } else {
    type = "Text";
    score += 5;
    flags.push("Non-URL payload: review before trusting");
  }

  score = Math.max(0, Math.min(100, score));

  let riskLevel = "Safe";
  if (score >= 80) riskLevel = "Critical";
  else if (score >= 50) riskLevel = "Dangerous";
  else if (score >= 20) riskLevel = "Caution";

  if (riskLevel === "Safe") kind = "alert-good";
  if (riskLevel === "Caution") kind = "alert-warn";
  if (riskLevel === "Dangerous") kind = "alert-bad";
  if (riskLevel === "Critical") kind = "alert-critical";

  return { type, riskLevel, score, flags, kind, openUrl };
}

function showResult(text) {
  lastResult = text;

  const analysis = analyzePayload(text);

  detectedTypeEl.textContent = analysis.type;
  riskEl.textContent = `${analysis.riskLevel} (${analysis.score}/100)`;
  rawEl.textContent = text;
  setFlags(analysis.flags);

  if (analysis.riskLevel === "Safe") {
    setAlert(analysis.kind, "Safe", "No obvious malicious patterns found. Still verify before opening.");
  } else if (analysis.riskLevel === "Caution") {
    setAlert(analysis.kind, "Caution", "Some suspicious patterns found. Open only if you trust the source.");
  } else if (analysis.riskLevel === "Dangerous") {
    setAlert(analysis.kind, "Dangerous", "High risk. Do NOT open unless you are 100% sure.");
  } else {
    setAlert(analysis.kind, "Critical", "Very high risk / potentially malicious. Do NOT open.");
  }

  copyBtn.disabled = false;

  if (analysis.openUrl && (analysis.riskLevel === "Safe" || analysis.riskLevel === "Caution")) {
    openBtn.disabled = false;
    openBtn.dataset.url = analysis.openUrl;
  } else {
    openBtn.disabled = true;
    openBtn.dataset.url = "";
  }

  rescanBtn.disabled = false;
}

function clearResult() {
  lastResult = null;
  detectedTypeEl.textContent = "—";
  riskEl.textContent = "—";
  rawEl.textContent = "—";
  setFlags([]);
  setAlert("alert-neutral", "No scan yet", "Start the camera or upload an image.");
  copyBtn.disabled = true;
  openBtn.disabled = true;
  openBtn.dataset.url = "";
}

function updateCameraStatus(text) {
  cameraStatus.textContent = text;
}

function stopScanLoop() {
  scanning = false;
  if (rafId) {
    cancelAnimationFrame(rafId);
    rafId = null;
  }
}

function scanFrame() {
  if (!scanning) return;

  if (video.readyState >= 2 && video.videoWidth > 0 && video.videoHeight > 0) {
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;

    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);

    const code = window.jsQR?.(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: "attemptBoth"
    });

    if (code?.data) {
      stopScanLoop();
      updateCameraStatus("QR detected");
      showResult(code.data);
      return;
    }
  }

  rafId = requestAnimationFrame(scanFrame);
}

async function startCamera() {
  if (stream) return;

  clearResult();

  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: {
        facingMode: { ideal: "environment" },
        width: { ideal: 1280 },
        height: { ideal: 720 }
      },
      audio: false
    });

    video.srcObject = stream;
    await video.play();

    startBtn.disabled = true;
    stopBtn.disabled = false;
    rescanBtn.disabled = false;

    scanning = true;
    updateCameraStatus("Scanning…");
    scanFrame();
  } catch (err) {
    stream = null;
    startBtn.disabled = false;
    stopBtn.disabled = true;
    rescanBtn.disabled = true;

    updateCameraStatus("Camera permission denied or unavailable");
    setAlert(
      "alert-warn",
      "Camera error",
      "Could not access the camera. Try HTTPS, allow permission, or use ‘Scan from Image’."
    );
  }
}

function stopCamera() {
  stopScanLoop();

  if (stream) {
    for (const track of stream.getTracks()) track.stop();
  }

  stream = null;
  video.srcObject = null;

  startBtn.disabled = false;
  stopBtn.disabled = true;
  rescanBtn.disabled = true;

  updateCameraStatus("Camera is off");
}

function rescan() {
  if (!stream) return;
  clearResult();
  scanning = true;
  updateCameraStatus("Scanning…");
  scanFrame();
}

async function scanImageFile(file) {
  if (!file) return;

  clearResult();

  const url = URL.createObjectURL(file);
  const img = new Image();
  img.decoding = "async";

  try {
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = reject;
      img.src = url;
    });

    canvas.width = img.naturalWidth || img.width;
    canvas.height = img.naturalHeight || img.height;
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = window.jsQR?.(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: "attemptBoth"
    });

    if (code?.data) {
      showResult(code.data);
    } else {
      setAlert("alert-warn", "No QR found", "The selected image does not contain a readable QR code.");
      setFlags(["Try a clearer image", "Increase lighting", "Avoid blurry screenshots"]);
      detectedTypeEl.textContent = "—";
      riskEl.textContent = "—";
      rawEl.textContent = "—";
    }
  } catch {
    setAlert("alert-warn", "Image error", "Could not read this image.");
  } finally {
    URL.revokeObjectURL(url);
    fileInput.value = "";
  }
}

function registerPwa() {
  if (!("serviceWorker" in navigator)) return;

  window.addEventListener("load", async () => {
    try {
      await navigator.serviceWorker.register("/sw.js");
    } catch {
      
    }
  });

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    installBtn.hidden = false;
  });

  installBtn.addEventListener("click", async () => {
    if (!deferredInstallPrompt) return;

    deferredInstallPrompt.prompt();
    await deferredInstallPrompt.userChoice;

    deferredInstallPrompt = null;
    installBtn.hidden = true;
  });
}

startBtn.addEventListener("click", startCamera);
stopBtn.addEventListener("click", stopCamera);
rescanBtn.addEventListener("click", rescan);
clearBtn.addEventListener("click", clearResult);

fileInput.addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  scanImageFile(file);
});

copyBtn.addEventListener("click", async () => {
  if (!lastResult) return;
  try {
    await navigator.clipboard.writeText(lastResult);
    setAlert("alert-good", "Copied", "QR payload copied to clipboard.");
  } catch {
    setAlert("alert-warn", "Copy failed", "Could not copy to clipboard in this browser.");
  }
});

openBtn.addEventListener("click", () => {
  const url = openBtn.dataset.url;
  if (!url) return;

  const ok = window.confirm(
    "Open this link in a new tab?\n\nIf you did not expect this destination, press Cancel."
  );
  if (!ok) return;

  window.open(url, "_blank", "noopener,noreferrer");
});

registerPwa();
clearResult();
updateCameraStatus("Camera is off");
