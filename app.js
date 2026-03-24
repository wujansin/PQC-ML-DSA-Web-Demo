/**
 * FIPS 204 ML-DSA 編碼後公鑰／私鑰／簽章長度（bytes）。
 * 與 NIST 標準及常見實作（如 liboqs）一致。
 * 註：本網頁仍為示範用亂數位元組，僅長度符合 ML-DSA；非密碼學意義上的真實金鑰產生。
 */
const keySpecByLevel = {
  "ML-DSA44": {
    label: "ML-DSA-44",
    publicKeyBytes: 1312,
    privateKeyBytes: 2560,
    signatureBytes: 2420
  },
  "ML-DSA65": {
    label: "ML-DSA-65",
    publicKeyBytes: 1952,
    privateKeyBytes: 4032,
    signatureBytes: 3309
  },
  "ML-DSA87": {
    label: "ML-DSA-87",
    publicKeyBytes: 2592,
    privateKeyBytes: 4896,
    signatureBytes: 4627
  }
};

const securityLevelEl = document.getElementById("securityLevel");
const displayFormatEl = document.getElementById("displayFormat");
const generateBtnEl = document.getElementById("generateBtn");
const publicKeyEl = document.getElementById("publicKey");
const privateKeyEl = document.getElementById("privateKey");
const copyPublicBtnEl = document.getElementById("copyPublicBtn");
const copyPrivateBtnEl = document.getElementById("copyPrivateBtn");
const publicCopyStatusEl = document.getElementById("publicCopyStatus");
const privateCopyStatusEl = document.getElementById("privateCopyStatus");
const messageInputEl = document.getElementById("messageInput");
const cyberTextInputEl = document.getElementById("cyberTextInput");
const signBtnEl = document.getElementById("signBtn");
const signStatusEl = document.getElementById("signStatus");
const signatureOutputEl = document.getElementById("signatureOutput");
const copySignatureBtnEl = document.getElementById("copySignatureBtn");
const signatureCopyStatusEl = document.getElementById("signatureCopyStatus");
const verifyBtnEl = document.getElementById("verifyBtn");
const verifyResultEl = document.getElementById("verifyResult");
const keyLengthInfoEl = document.getElementById("keyLengthInfo");

/** 簽章前綴隨機 nonce（bytes），使相同 Message/CyberText 每次 Sign 仍不同；Verify 時從簽章讀回。 */
const SIGNATURE_NONCE_BYTES = 32;

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function formatBytes(bytes, format) {
  if (format === "hex") {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  const tokens = Array.from(bytes, (b) => `0x${b.toString(16).padStart(2, "0").toUpperCase()}`);
  const lines = [];
  for (let i = 0; i < tokens.length; i += 16) {
    lines.push(`${tokens.slice(i, i + 16).join(",")},`);
  }
  return lines.join("\n");
}

function generateKeyPair() {
  const selectedLevel = securityLevelEl.value;
  const selectedFormat = displayFormatEl.value;
  const spec = keySpecByLevel[selectedLevel];

  const publicKeyBytes = randomBytes(spec.publicKeyBytes);
  const privateKeyBytes = randomBytes(spec.privateKeyBytes);

  publicKeyEl.value = formatBytes(publicKeyBytes, selectedFormat);
  privateKeyEl.value = formatBytes(privateKeyBytes, selectedFormat);
  keyLengthInfoEl.textContent = `參數組：${spec.label}（FIPS 204 ML-DSA）｜Public Key：${spec.publicKeyBytes} bytes｜Private Key：${spec.privateKeyBytes} bytes`;
  publicCopyStatusEl.textContent = "";
  privateCopyStatusEl.textContent = "";
  signStatusEl.textContent = "";
  signatureOutputEl.value = "";
  signatureCopyStatusEl.textContent = "";
  verifyResultEl.textContent = "";
}

function setCopyStatus(element, text) {
  element.textContent = text;
  setTimeout(() => {
    if (element.textContent === text) {
      element.textContent = "";
    }
  }, 1800);
}

async function copyText(textAreaElement, statusElement, emptyMessage, successMessage) {
  const value = textAreaElement.value.trim();
  if (!value) {
    setCopyStatus(statusElement, emptyMessage);
    return;
  }

  try {
    await navigator.clipboard.writeText(value);
    setCopyStatus(statusElement, successMessage);
  } catch (_error) {
    // Fallback for restricted clipboard permission.
    textAreaElement.focus();
    textAreaElement.select();
    const copied = document.execCommand("copy");
    setCopyStatus(statusElement, copied ? successMessage : "複製失敗");
  }
}

function textToBytes(text) {
  return new TextEncoder().encode(text);
}

function bytesToHexWithSpace(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(" ");
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function buildSignatureBytes(payloadBytes, signatureLength) {
  const chunks = [];
  let generated = 0;
  let counter = 0;

  while (generated < signatureLength) {
    const counterBytes = new Uint8Array([
      (counter >>> 24) & 0xff,
      (counter >>> 16) & 0xff,
      (counter >>> 8) & 0xff,
      counter & 0xff
    ]);
    const input = new Uint8Array(payloadBytes.length + counterBytes.length);
    input.set(payloadBytes, 0);
    input.set(counterBytes, payloadBytes.length);

    const digestBuffer = await crypto.subtle.digest("SHA-256", input);
    const digestBytes = new Uint8Array(digestBuffer);
    chunks.push(digestBytes);
    generated += digestBytes.length;
    counter += 1;
  }

  const signature = new Uint8Array(signatureLength);
  let offset = 0;
  for (const chunk of chunks) {
    const copyLen = Math.min(chunk.length, signatureLength - offset);
    signature.set(chunk.subarray(0, copyLen), offset);
    offset += copyLen;
    if (offset >= signatureLength) {
      break;
    }
  }
  return signature;
}

function buildPayloadBytes(messageText, cyberTextRaw) {
  const cyberTextIsEmpty = cyberTextRaw.trim() === "";
  const cyberText = cyberTextIsEmpty ? "NULL" : cyberTextRaw;
  const messageBytes = textToBytes(messageText);
  const cyberTextBytes = textToBytes(cyberText);
  const payload = new Uint8Array(messageBytes.length + cyberTextBytes.length + 1);
  payload.set(messageBytes, 0);
  payload[messageBytes.length] = 0x00;
  payload.set(cyberTextBytes, messageBytes.length + 1);

  return { messageBytes, cyberTextBytes, cyberTextIsEmpty, payload };
}

function parseSignatureTextToBytes(signatureText, expectedLength) {
  const normalized = signatureText.trim();
  if (!normalized) {
    return { ok: false, error: "請先產生 Signature" };
  }

  if (normalized.includes("0x")) {
    const parts = normalized.split(",").map((part) => part.trim()).filter(Boolean);
    if (parts.length !== expectedLength) {
      return { ok: false, error: "Signature 長度不正確" };
    }
    const bytes = new Uint8Array(expectedLength);
    for (let i = 0; i < parts.length; i += 1) {
      const m = /^0x([0-9a-fA-F]{2})$/.exec(parts[i]);
      if (!m) {
        return { ok: false, error: "Signature 格式錯誤" };
      }
      bytes[i] = Number.parseInt(m[1], 16);
    }
    return { ok: true, bytes };
  }

  const hex = normalized.replace(/\s+/g, "");
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    return { ok: false, error: "Signature 格式錯誤" };
  }
  if (hex.length / 2 !== expectedLength) {
    return { ok: false, error: "Signature 長度不正確" };
  }
  const bytes = new Uint8Array(expectedLength);
  for (let i = 0; i < expectedLength; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return { ok: true, bytes };
}

function areBytesEqual(a, b) {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

async function signMessage() {
  const selectedLevel = securityLevelEl.value;
  const selectedFormat = displayFormatEl.value;
  const spec = keySpecByLevel[selectedLevel];

  const { messageBytes, cyberTextBytes, cyberTextIsEmpty, payload } = buildPayloadBytes(
    messageInputEl.value,
    cyberTextInputEl.value
  );

  const nonce = randomBytes(SIGNATURE_NONCE_BYTES);
  const payloadWithNonce = concatBytes(payload, nonce);
  const bodyLength = spec.signatureBytes - SIGNATURE_NONCE_BYTES;
  const bodyBytes = await buildSignatureBytes(payloadWithNonce, bodyLength);
  const signatureBytes = new Uint8Array(spec.signatureBytes);
  signatureBytes.set(nonce, 0);
  signatureBytes.set(bodyBytes, SIGNATURE_NONCE_BYTES);
  signatureOutputEl.value = formatBytes(signatureBytes, selectedFormat);
  const cyberTextDisplay = cyberTextIsEmpty ? "NULL" : bytesToHexWithSpace(cyberTextBytes);
  signStatusEl.textContent = `Message(hex): ${bytesToHexWithSpace(messageBytes)} | CyberText(hex): ${cyberTextDisplay}`;
  signatureCopyStatusEl.textContent = "";
  verifyResultEl.textContent = "";
}

async function verifySignature() {
  const selectedLevel = securityLevelEl.value;
  const spec = keySpecByLevel[selectedLevel];
  const parsedSignature = parseSignatureTextToBytes(signatureOutputEl.value, spec.signatureBytes);
  if (!parsedSignature.ok) {
    verifyResultEl.textContent = `驗證失敗：${parsedSignature.error}`;
    return;
  }

  const { payload } = buildPayloadBytes(messageInputEl.value, cyberTextInputEl.value);
  const sigBytes = parsedSignature.bytes;
  const nonce = sigBytes.subarray(0, SIGNATURE_NONCE_BYTES);
  const body = sigBytes.subarray(SIGNATURE_NONCE_BYTES);
  const payloadWithNonce = concatBytes(payload, nonce);
  const expectedBody = await buildSignatureBytes(payloadWithNonce, body.length);
  const verified = areBytesEqual(body, expectedBody);
  verifyResultEl.textContent = verified ? "驗證結果：成功" : "驗證結果：失敗";
}

securityLevelEl.addEventListener("change", () => {
  keyLengthInfoEl.textContent = "";
});

generateBtnEl.addEventListener("click", generateKeyPair);
copyPublicBtnEl.addEventListener("click", () =>
  copyText(publicKeyEl, publicCopyStatusEl, "請先產生 Public Key", "Public Key 已複製")
);
copyPrivateBtnEl.addEventListener("click", () =>
  copyText(privateKeyEl, privateCopyStatusEl, "請先產生 Private Key", "Private Key 已複製")
);
copySignatureBtnEl.addEventListener("click", () =>
  copyText(signatureOutputEl, signatureCopyStatusEl, "請先產生 Signature", "Signature 已複製")
);
signBtnEl.addEventListener("click", () => {
  signMessage().catch(() => {
    signStatusEl.textContent = "簽章失敗";
  });
});
verifyBtnEl.addEventListener("click", () => {
  verifySignature().catch(() => {
    verifyResultEl.textContent = "驗證失敗：系統錯誤";
  });
});
