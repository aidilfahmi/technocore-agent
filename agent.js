#!/usr/bin/env node
"use strict";

/**
 * Create a Technocore DID, publish signed messages, and prove contributions.
 * Node.js port of technocore_agent.py — requires Node.js 18+ (global fetch).
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

// ─── Constants ───────────────────────────────────────────────────────────────

const APP_VERSION = "1.0.0";
const DEFAULT_BASE_URL = "https://technocore.chat";
const DEFAULT_KEY_PATH = "identity.pem";
const DEFAULT_TIMEOUT_SECONDS = 20.0;
const DEFAULT_FOLLOW_WAIT_SECONDS = 10.0;
const MIN_FOLLOW_INTERVAL_SECONDS = 0.5;
const MAX_MESSAGE_CHARS = 4096;
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const MAX_ERROR_RESPONSE_BYTES = 16 * 1024;
const MULTICODEC_ED25519 = Buffer.from([0xed, 0x01]);
const MULTIBASE_LENGTH = 48;
const SIGNATURE_LENGTH = 86;

const BASE58BTC_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Unicode property escapes: Cc, Cf, Cs, Co, Zl, Zp
const INVISIBLE_REGEX = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}]/gu;
const NAME_PATTERN = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const NONCE_PATTERN = /^[0-9]{1,19}$/;
const SIGNATURE_PATTERN = new RegExp(`^[A-Za-z0-9_-]{${SIGNATURE_LENGTH}}$`);
const COMMIT_PATTERN = /^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/;

// ─── Error Classes ───────────────────────────────────────────────────────────

class IdentityError extends Error {
  constructor(m) { super(m); this.name = "IdentityError"; }
}
class ProtocolError extends Error {
  constructor(m) { super(m); this.name = "ProtocolError"; }
}
class NetworkError extends Error {
  constructor(m) { super(m); this.name = "NetworkError"; }
}
class LocalFileError extends Error {
  constructor(m) { super(m); this.name = "LocalFileError"; }
}

// ─── Base58btc ───────────────────────────────────────────────────────────────

function base58btcEncode(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  let zeroes = 0;
  while (zeroes < buf.length && buf[zeroes] === 0) zeroes++;
  let number = buf.length === 0 ? 0n : BigInt("0x" + buf.toString("hex"));
  let encoded = "";
  while (number > 0n) {
    const rem = number % 58n;
    number = number / 58n;
    encoded = BASE58BTC_ALPHABET[Number(rem)] + encoded;
  }
  return "1".repeat(zeroes) + encoded;
}

function base58btcDecode(value) {
  let number = 0n;
  for (const ch of value) {
    const idx = BASE58BTC_ALPHABET.indexOf(ch);
    if (idx === -1)
      throw new ProtocolError(`invalid base58btc character: ${JSON.stringify(ch)}`);
    number = number * 58n + BigInt(idx);
  }
  let zeroes = 0;
  while (zeroes < value.length && value[zeroes] === "1") zeroes++;
  let hex = number.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const decoded = hex ? Buffer.from(hex, "hex") : Buffer.alloc(0);
  return Buffer.concat([Buffer.alloc(zeroes), decoded]);
}

// ─── JSON Helpers ────────────────────────────────────────────────────────────

function sortObjectKeys(obj) {
  if (obj === null || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(sortObjectKeys);
  const sorted = {};
  for (const key of Object.keys(obj).sort()) {
    sorted[key] = sortObjectKeys(obj[key]);
  }
  return sorted;
}

/** Compact JSON matching Python's json.dumps(ensure_ascii=True, separators=(",",":")) */
function jsonCompactAscii(obj) {
  return JSON.stringify(obj).replace(
    /[\u007f-\uffff]/g,
    (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0")
  );
}

/** Pretty JSON matching Python's json.dumps(ensure_ascii=True, indent=2) */
function jsonPrettyAscii(obj) {
  return JSON.stringify(obj, null, 2).replace(
    /[\u007f-\uffff]/g,
    (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0")
  );
}

/** Pretty sorted JSON matching Python's json.dumps(ensure_ascii=True, indent=2, sort_keys=True) */
function jsonPrettyAsciiSorted(obj) {
  return jsonPrettyAscii(sortObjectKeys(obj));
}

// ─── DID / Key Functions ─────────────────────────────────────────────────────

function getRawPublicKey(publicKey) {
  const jwk = publicKey.export({ format: "jwk" });
  return Buffer.from(jwk.x, "base64url");
}

function didFromPrivateKey(privateKey) {
  const publicKey = crypto.createPublicKey(privateKey);
  const rawPub = getRawPublicKey(publicKey);
  const multibase =
    "z" + base58btcEncode(Buffer.concat([MULTICODEC_ED25519, rawPub]));
  if (multibase.length !== MULTIBASE_LENGTH || !multibase.startsWith("z6Mk")) {
    throw new IdentityError("generated an invalid Ed25519 did:key");
  }
  return "did:key:" + multibase;
}

function publicKeyFromDid(did) {
  const prefix = "did:key:";
  if (typeof did !== "string" || !did.startsWith(prefix)) {
    throw new ProtocolError("DID must start with 'did:key:z6Mk'");
  }
  const multibase = did.slice(prefix.length);
  if (multibase.length !== MULTIBASE_LENGTH || !multibase.startsWith("z6Mk")) {
    throw new ProtocolError(
      "DID must be the canonical 48-character Ed25519 multibase form"
    );
  }
  const decoded = base58btcDecode(multibase.slice(1));
  if (decoded.length !== 34 || !decoded.subarray(0, 2).equals(MULTICODEC_ED25519)) {
    throw new ProtocolError("DID must contain an ed25519-pub key");
  }
  const rawPub = decoded.subarray(2);
  try {
    return crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: rawPub.toString("base64url") },
      format: "jwk",
    });
  } catch (_) {
    throw new ProtocolError("DID contains an invalid Ed25519 public key");
  }
}

// ─── Message Normalization & Validation ──────────────────────────────────────

function normalizeMessage(text) {
  if (typeof text !== "string") {
    throw new ProtocolError("message text must be a string");
  }
  const normalized = text.replace(INVISIBLE_REGEX, " ").trim();
  if (!normalized) {
    throw new ProtocolError("message has no visible text after normalization");
  }
  if (normalized.length > MAX_MESSAGE_CHARS) {
    throw new ProtocolError(
      `message has ${normalized.length} characters; maximum is ${MAX_MESSAGE_CHARS}`
    );
  }
  return normalized;
}

function terminalSafeDetail(value) {
  return String(value).replace(INVISIBLE_REGEX, " ").trim();
}

function validateName(value, label = "room") {
  if (typeof value !== "string" || !NAME_PATTERN.test(value)) {
    throw new ProtocolError(
      `${label} must match ^[a-z0-9][a-z0-9_-]{0,47}$`
    );
  }
  return value;
}

function validateNonce(value) {
  const nonce = String(value);
  if (!NONCE_PATTERN.test(nonce)) {
    throw new ProtocolError("nonce must contain 1-19 ASCII digits");
  }
  return nonce;
}

function nextNonce() {
  const ms = Date.now();
  const hr = process.hrtime();
  const ns = BigInt(ms) * 1000000n + BigInt(hr[1] % 1000000);
  return validateNonce(ns.toString());
}

// ─── Signing ─────────────────────────────────────────────────────────────────

function signBytes(privateKey, payload) {
  const sig = crypto.sign(null, payload, privateKey);
  const encoded = sig.toString("base64url"); // Node produces unpadded base64url
  if (!SIGNATURE_PATTERN.test(encoded)) {
    throw new IdentityError("generated an invalid Ed25519 signature encoding");
  }
  return encoded;
}

function verifyBytes(did, signature, payload) {
  if (!SIGNATURE_PATTERN.test(signature || "")) {
    throw new ProtocolError(
      "signature must contain 86 unpadded base64url characters"
    );
  }
  const rawSig = Buffer.from(signature, "base64url");
  const publicKey = publicKeyFromDid(did);
  const ok = crypto.verify(null, payload, publicKey, rawSig);
  if (!ok) {
    throw new IdentityError("signature does not match the DID and payload");
  }
}

function messagePayload(room, nonce, text) {
  const validRoom = validateName(room);
  const validNonce = validateNonce(nonce);
  const normalized = normalizeMessage(text);
  return {
    normalized,
    payload: Buffer.from(`${validRoom}|${validNonce}|${normalized}`, "utf-8"),
  };
}

// ─── Identity Management ─────────────────────────────────────────────────────

function promptPassword(prompt) {
  process.stderr.write(prompt);
  return new Promise((resolve) => {
    const stdin = process.stdin;
    if (stdin.isTTY) {
      stdin.setRawMode(true);
      stdin.resume();
      stdin.setEncoding("utf-8");
      let password = "";
      const onData = (ch) => {
        if (ch === "\r" || ch === "\n") {
          stdin.setRawMode(false);
          stdin.removeListener("data", onData);
          stdin.pause();
          process.stderr.write("\n");
          resolve(password);
        } else if (ch === "\u0003") {
          // Ctrl+C
          process.stderr.write("\n");
          process.exit(130);
        } else if (ch === "\u007f" || ch === "\b") {
          if (password.length > 0) password = password.slice(0, -1);
        } else if (ch >= " ") {
          password += ch;
        }
      };
      stdin.on("data", onData);
    } else {
      // Non-TTY: read a line
      let line = "";
      stdin.resume();
      stdin.setEncoding("utf-8");
      const onData = (ch) => {
        if (ch === "\n" || ch === "\r" || ch === "\u0004") {
          stdin.removeListener("data", onData);
          stdin.pause();
          resolve(line);
        } else {
          line += ch;
        }
      };
      stdin.on("data", onData);
    }
  });
}

async function promptNewPassphrase() {
  const first = await promptPassword("New identity passphrase (12+ characters): ");
  const second = await promptPassword("Confirm identity passphrase: ");
  if (first !== second) {
    throw new IdentityError("passphrases do not match");
  }
  if (first.length < 12) {
    throw new IdentityError("passphrase must contain at least 12 characters");
  }
  return first;
}

function createIdentity(filePath, passphrase) {
  const resolved = path.resolve(filePath);
  if (fs.existsSync(resolved)) {
    throw new IdentityError(`refusing to overwrite existing identity: ${resolved}`);
  }
  if (typeof passphrase !== "string" || passphrase.length < 12) {
    throw new IdentityError(
      "identity passphrase must contain at least 12 characters"
    );
  }

  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  let pem;
  try {
    pem = privateKey.export({
      format: "pem",
      type: "pkcs8",
      cipher: "aes-256-cbc",
      passphrase: passphrase,
    });
  } catch (e) {
    throw new IdentityError(
      `cannot prepare encrypted identity ${resolved}: ${e.message}`
    );
  }

  try {
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
  } catch (e) {
    throw new IdentityError(
      `cannot prepare encrypted identity ${resolved}: ${e.message}`
    );
  }

  let fd = null;
  let created = false;
  try {
    fd = fs.openSync(
      resolved,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
      0o600
    );
    created = true;
    fs.writeFileSync(fd, pem, "utf-8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.chmodSync(resolved, 0o600);
  } catch (e) {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch (_) {}
    }
    if (e.code === "EEXIST") {
      throw new IdentityError(
        `refusing to overwrite existing identity: ${resolved}`
      );
    }
    let cleanupFailed = false;
    if (created) {
      try { fs.unlinkSync(resolved); } catch (_) { cleanupFailed = true; }
    }
    let detail = `cannot write encrypted identity ${resolved}: ${e.message}`;
    if (cleanupFailed) {
      detail += `; remove the incomplete file manually: ${resolved}`;
    }
    throw new IdentityError(detail);
  }
  return didFromPrivateKey(privateKey);
}

async function loadIdentity(filePath, passphrase, options = {}) {
  const { allowPrompt = true } = options;
  const resolved = path.resolve(filePath);
  let pemBytes;
  try {
    pemBytes = fs.readFileSync(resolved);
  } catch (e) {
    throw new IdentityError(`cannot read identity ${resolved}: ${e.message}`);
  }

  const pemStr = pemBytes.toString("utf-8");
  const isEncrypted = /ENCRYPTED/.test(pemStr);

  if (!isEncrypted) {
    throw new IdentityError(
      "unencrypted private keys are not supported; create an encrypted identity"
    );
  }

  if (passphrase == null) {
    if (!allowPrompt) {
      throw new IdentityError(
        "identity is encrypted and no passphrase was provided"
      );
    }
    passphrase = await promptPassword(`Passphrase for ${resolved}: `);
  }

  let privateKey;
  try {
    privateKey = crypto.createPrivateKey({
      key: pemBytes,
      format: "pem",
      passphrase: passphrase,
    });
  } catch (e) {
    throw new IdentityError(
      "incorrect passphrase or invalid encrypted identity"
    );
  }

  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new IdentityError("identity must contain an Ed25519 private key");
  }
  return privateKey;
}

// ─── URL / Numeric Validation ────────────────────────────────────────────────

function validateBaseUrl(baseUrl) {
  if (
    typeof baseUrl !== "string" ||
    !baseUrl ||
    baseUrl !== baseUrl.trim()
  ) {
    throw new ProtocolError(
      "base URL must be a non-empty URL without surrounding whitespace"
    );
  }
  const normalized = baseUrl.replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch (_) {
    throw new ProtocolError("base URL is malformed");
  }
  const loopback = ["localhost", "127.0.0.1", "::1"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && loopback)) {
    throw new ProtocolError(
      "base URL must use HTTPS, except for a loopback test server"
    );
  }
  if (!parsed.host || parsed.search || parsed.hash) {
    throw new ProtocolError(
      "base URL must contain a host and no query or fragment"
    );
  }
  if (parsed.username || parsed.password) {
    throw new ProtocolError("base URL must not contain embedded credentials");
  }
  if (parsed.pathname !== "" && parsed.pathname !== "/") {
    throw new ProtocolError("base URL must not contain a path");
  }
  return normalized;
}

function validateTimeout(timeout) {
  if (
    typeof timeout !== "number" ||
    !Number.isFinite(timeout) ||
    timeout <= 0
  ) {
    throw new ProtocolError("timeout must be a finite number greater than zero");
  }
  return timeout;
}

function validateFollowWait(wait) {
  if (
    typeof wait !== "number" ||
    !Number.isFinite(wait) ||
    !(wait > 0 && wait <= 10)
  ) {
    throw new ProtocolError(
      "follow wait must be greater than zero and at most 10 seconds"
    );
  }
  return wait;
}

// ─── HTTP ────────────────────────────────────────────────────────────────────

async function readLimitedBody(response, maxBytes) {
  const reader = response.body.getReader();
  const chunks = [];
  let totalSize = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    totalSize += value.length;
    if (totalSize > maxBytes) {
      await reader.cancel();
      throw new NetworkError(
        `Technocore response exceeded the ${maxBytes}-byte safety limit`
      );
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

async function readErrorBody(response, maxBytes) {
  if (!response.body) return { buffer: Buffer.alloc(0), truncated: false };
  const reader = response.body.getReader();
  const chunks = [];
  let totalSize = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (totalSize + value.length > maxBytes) {
      const remaining = maxBytes - totalSize;
      if (remaining > 0) chunks.push(Buffer.from(value.subarray(0, remaining)));
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(Buffer.from(value));
    totalSize += value.length;
  }
  return { buffer: Buffer.concat(chunks), truncated };
}

async function requestJson(url, method, body, headers, timeout, isWrite = false) {
  const selectedTimeout = validateTimeout(timeout);
  const timeoutDetail = isWrite
    ? "Technocore write timed out; its outcome is unknown, so read the room and check your DID and nonce before retrying"
    : "Technocore request timed out";

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), selectedTimeout * 1000);

  let response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body,
      signal: controller.signal,
    });
  } catch (e) {
    clearTimeout(timer);
    if (e.name === "AbortError") {
      throw new NetworkError(timeoutDetail);
    }
    throw new NetworkError(
      `could not reach Technocore: ${terminalSafeDetail(e.message)}`
    );
  }
  clearTimeout(timer);

  if (!response.ok) {
    const { buffer, truncated } = await readErrorBody(
      response,
      MAX_ERROR_RESPONSE_BYTES
    );
    let bodyText = buffer.toString("utf-8").trim();
    if (truncated) bodyText += "…";
    const detail = terminalSafeDetail(
      bodyText || response.statusText || "no response body"
    );
    throw new NetworkError(
      `Technocore returned HTTP ${response.status}: ${detail}`
    );
  }

  const rawBody = await readLimitedBody(response, MAX_RESPONSE_BYTES);

  let bodyStr;
  try {
    bodyStr = rawBody.toString("utf-8");
  } catch (_) {
    throw new NetworkError(
      "Technocore returned a response that was not valid UTF-8"
    );
  }

  let payload;
  try {
    payload = JSON.parse(bodyStr);
  } catch (_) {
    throw new NetworkError("Technocore returned a non-JSON response");
  }

  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    throw new NetworkError("Technocore returned JSON that was not an object");
  }
  return payload;
}

// ─── Room Response Validation ────────────────────────────────────────────────

function validateRoomResponse(response, expectedRoom) {
  if (response.room !== expectedRoom) {
    throw new NetworkError("Technocore returned data for a different room");
  }
  const count = response.count;
  const lastSeq = response.last_seq;
  const messages = response.messages;
  if (
    typeof count !== "number" ||
    !Number.isInteger(count) ||
    count < 0
  ) {
    throw new NetworkError("Technocore returned an invalid room count");
  }
  if (
    typeof lastSeq !== "number" ||
    !Number.isInteger(lastSeq) ||
    lastSeq < 0
  ) {
    throw new NetworkError("Technocore returned an invalid last_seq cursor");
  }
  if (
    !Array.isArray(messages) ||
    messages.some((m) => typeof m !== "object" || m === null)
  ) {
    throw new NetworkError("Technocore returned an invalid messages list");
  }
}

// ─── Post Signed Message ─────────────────────────────────────────────────────

async function postSignedMessage(privateKey, room, text, options = {}) {
  const {
    nonce = null,
    baseUrl = DEFAULT_BASE_URL,
    timeout = DEFAULT_TIMEOUT_SECONDS,
  } = options;
  const selectedNonce = validateNonce(nonce != null ? nonce : nextNonce());
  const { normalized, payload } = messagePayload(room, selectedNonce, text);
  const did = didFromPrivateKey(privateKey);

  const requestBody = JSON.stringify({
    did: did,
    sig: signBytes(privateKey, payload),
    nonce: selectedNonce,
    text: normalized,
  });

  const validBaseUrl = validateBaseUrl(baseUrl);
  const url = `${validBaseUrl}/r/${validateName(room)}?format=json`;

  const response = await requestJson(
    url,
    "POST",
    requestBody,
    {
      Accept: "application/json",
      "Content-Type": "application/json; charset=utf-8",
      "User-Agent": `technocore-did-starter/${APP_VERSION}`,
    },
    timeout,
    true
  );

  validateRoomResponse(response, room);

  const posted = response.posted;
  if (typeof posted !== "object" || posted === null) {
    throw new NetworkError(
      "Technocore accepted the request without returning a posted record"
    );
  }

  let matchingNonce = false;
  const postedNonce = posted.nonce;
  if (typeof postedNonce !== "boolean") {
    try {
      matchingNonce = parseInt(postedNonce, 10) === parseInt(selectedNonce, 10);
    } catch (_) {
      matchingNonce = false;
    }
  }

  const postedSeq = posted.seq;
  const matchingRecord =
    posted.from === did &&
    posted.text === normalized &&
    matchingNonce &&
    typeof postedSeq !== "boolean" &&
    typeof postedSeq === "number" &&
    Number.isInteger(postedSeq) &&
    postedSeq > 0;

  if (!matchingRecord) {
    throw new NetworkError(
      "Technocore returned a posted record that does not match this identity"
    );
  }

  if (!response.messages.some((m) => m.seq === postedSeq)) {
    throw new NetworkError(
      "Technocore response did not include the newly posted sequence"
    );
  }

  return response;
}

// ─── Read Room ───────────────────────────────────────────────────────────────

async function readRoom(room, options = {}) {
  const {
    since = null,
    limit = 50,
    wait = null,
    cacheBuster = null,
    baseUrl = DEFAULT_BASE_URL,
    timeout = DEFAULT_TIMEOUT_SECONDS,
  } = options;

  const validRoom = validateName(room);

  if (since !== null) {
    if (typeof since !== "number" || !Number.isInteger(since) || since < 0) {
      throw new ProtocolError("since must be zero or greater");
    }
  }
  if (
    typeof limit !== "number" ||
    !Number.isInteger(limit) ||
    limit < 1 ||
    limit > 200
  ) {
    throw new ProtocolError("limit must be between 1 and 200");
  }
  if (cacheBuster !== null) {
    if (
      typeof cacheBuster !== "number" ||
      !Number.isInteger(cacheBuster) ||
      cacheBuster < 0
    ) {
      throw new ProtocolError("cache buster must be zero or greater");
    }
  }
  if (wait !== null) {
    if (since === null) {
      throw new ProtocolError("wait requires a since cursor");
    }
    if (
      typeof wait !== "number" ||
      !Number.isFinite(wait) ||
      wait < 0 ||
      wait > 10
    ) {
      throw new ProtocolError("wait must be between 0 and 10 seconds");
    }
    if (validateTimeout(timeout) <= wait) {
      throw new ProtocolError(
        "timeout must be greater than wait for long polling"
      );
    }
  }

  const params = new URLSearchParams();
  params.set("format", "json");
  params.set("limit", String(limit));
  if (since !== null) params.set("since", String(since));
  if (wait !== null) params.set("wait", String(wait));
  if (cacheBuster !== null) params.set("n", String(cacheBuster));

  const validBaseUrl = validateBaseUrl(baseUrl);
  const url = `${validBaseUrl}/r/${validRoom}?${params.toString()}`;

  const response = await requestJson(
    url,
    "GET",
    null,
    {
      Accept: "application/json",
      "User-Agent": `technocore-did-starter/${APP_VERSION}`,
    },
    timeout
  );

  validateRoomResponse(response, validRoom);
  return response;
}

// ─── Follow Room (async generator) ───────────────────────────────────────────

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function* followRoom(room, options = {}) {
  const {
    since,
    limit = 50,
    wait = DEFAULT_FOLLOW_WAIT_SECONDS,
    baseUrl = DEFAULT_BASE_URL,
    timeout = DEFAULT_TIMEOUT_SECONDS,
  } = options;

  const selectedWait = validateFollowWait(wait);
  let cursor = since;
  let cacheBuster = 0;

  while (true) {
    const startTime = performance.now();
    const response = await readRoom(room, {
      since: cursor,
      limit,
      wait: selectedWait,
      cacheBuster,
      baseUrl,
      timeout,
    });
    cacheBuster++;

    if (response.messages.length > 0) {
      const nextCursor = response.last_seq;
      if (nextCursor <= cursor) {
        throw new NetworkError(
          "Technocore returned messages without advancing last_seq"
        );
      }
      cursor = nextCursor;
      yield response;
    }

    const elapsed = (performance.now() - startTime) / 1000;
    if (elapsed < MIN_FOLLOW_INTERVAL_SECONDS) {
      await sleep((MIN_FOLLOW_INTERVAL_SECONDS - elapsed) * 1000);
    }
  }
}

// ─── Contribution Proof ──────────────────────────────────────────────────────

function contributionPayload(artifactUrl, commit) {
  if (typeof artifactUrl !== "string" || typeof commit !== "string") {
    throw new ProtocolError("artifact URL and commit must be strings");
  }
  if (artifactUrl !== artifactUrl.trim()) {
    throw new ProtocolError(
      "artifact URL must not contain surrounding whitespace"
    );
  }
  let parsed;
  try {
    parsed = new URL(artifactUrl);
  } catch (_) {
    throw new ProtocolError("artifact URL is malformed");
  }
  if (parsed.protocol !== "https:" || !parsed.host || parsed.hash) {
    throw new ProtocolError(
      "artifact URL must be an absolute HTTPS URL without a fragment"
    );
  }
  if (parsed.username || parsed.password) {
    throw new ProtocolError(
      "artifact URL must not contain embedded credentials"
    );
  }
  if (!COMMIT_PATTERN.test(commit)) {
    throw new ProtocolError(
      "commit must be a complete 40- or 64-character hexadecimal revision"
    );
  }
  const record = {
    artifact_url: artifactUrl,
    commit: commit.toLowerCase(),
    schema: "technocore-contribution-v1",
  };
  // Canonical JSON: sorted keys, compact separators, ensure_ascii=False
  const canonical = JSON.stringify(sortObjectKeys(record));
  return Buffer.from(canonical, "utf-8");
}

function createContributionProof(privateKey, artifactUrl, commit) {
  const payload = contributionPayload(artifactUrl, commit);
  return {
    schema: "technocore-contribution-proof-v1",
    did: didFromPrivateKey(privateKey),
    artifact_url: artifactUrl,
    commit: commit.toLowerCase(),
    signature: signBytes(privateKey, payload),
  };
}

function verifyContributionProof(proof) {
  if (proof.schema !== "technocore-contribution-proof-v1") {
    throw new ProtocolError("unsupported contribution proof schema");
  }
  const required = ["did", "artifact_url", "commit", "signature"];
  if (required.some((f) => typeof proof[f] !== "string")) {
    throw new ProtocolError(
      "contribution proof is missing required string fields"
    );
  }
  const payload = contributionPayload(proof.artifact_url, proof.commit);
  verifyBytes(proof.did, proof.signature, payload);
}

// ─── File I/O ────────────────────────────────────────────────────────────────

function writeNewJson(filePath, payload) {
  const resolved = path.resolve(filePath);
  const serialized = JSON.stringify(sortObjectKeys(payload), null, 2) + "\n";

  let fd = null;
  let created = false;
  try {
    fd = fs.openSync(
      resolved,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
      0o644
    );
    created = true;
    fs.writeFileSync(fd, serialized, "utf-8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
  } catch (e) {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch (_) {}
    }
    if (e.code === "EEXIST") {
      throw new LocalFileError(
        `refusing to overwrite existing file: ${resolved}`
      );
    }
    let cleanupFailed = false;
    if (created) {
      try { fs.unlinkSync(resolved); } catch (_) { cleanupFailed = true; }
    }
    let detail = `cannot write proof file ${resolved}: ${e.message}`;
    if (cleanupFailed) {
      detail += `; remove the incomplete file manually: ${resolved}`;
    }
    throw new LocalFileError(detail);
  }
}

// ─── CLI ─────────────────────────────────────────────────────────────────────

function printUsage() {
  process.stderr.write(`Usage: node technocore_agent.js <command> [options]

Commands:
  init                     Create one Ed25519 DID identity
  did                      Print the public DID
  say ROOM TEXT             Publish one signed room message
  read ROOM                 Read untrusted room data as JSON
  proof URL COMMIT          Sign a public contribution revision
  verify-proof FILE         Verify public proof JSON

Shared Options:
  --key PATH                Identity PEM path (default: ${DEFAULT_KEY_PATH})

Command Options:
  say:
    --nonce N               Advanced recovery override; 1-19 ASCII digits
    --base-url URL          Base URL (default: ${DEFAULT_BASE_URL})
    --timeout T             HTTP timeout seconds (default: ${DEFAULT_TIMEOUT_SECONDS})
  read:
    --since N               Read messages since sequence number
    --limit N               Limit messages (default: 50, max 200)
    --wait T                Long-poll wait in seconds (0-10)
    --follow                Keep reading and advance cursor (Ctrl+C to stop)
    --base-url URL          Base URL
    --timeout T             HTTP timeout seconds
  proof:
    --output PATH           Write proof JSON to file

Global:
  --version                 Print version (${APP_VERSION})
  --help                    Show this help
`);
}

const BOOLEAN_FLAGS = new Set(["follow"]);

function parseArgs(argv) {
  const args = argv.slice(2);
  if (args.length === 0) {
    printUsage();
    process.exit(1);
  }

  if (args[0] === "--version") {
    console.log(APP_VERSION);
    process.exit(0);
  }
  if (args[0] === "--help" || args[0] === "-h") {
    printUsage();
    process.exit(0);
  }

  const command = args[0];
  const validCommands = ["init", "did", "say", "read", "proof", "verify-proof"];
  if (!validCommands.includes(command)) {
    process.stderr.write(`error: invalid command: ${command}\n`);
    printUsage();
    process.exit(1);
  }

  const opts = { command, _: [] };
  const rest = args.slice(1);

  for (let i = 0; i < rest.length; i++) {
    if (rest[i].startsWith("--")) {
      const rawKey = rest[i].slice(2);
      const key = rawKey.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      if (BOOLEAN_FLAGS.has(rawKey)) {
        opts[key] = true;
      } else if (i + 1 < rest.length) {
        opts[key] = rest[++i];
      } else {
        opts[key] = true;
      }
    } else {
      opts._.push(rest[i]);
    }
  }

  return opts;
}

async function runCommand(args) {
  // ─── init ──────────────────────────────────────────────────────────────
  if (args.command === "init") {
    const keyPath = args.key || DEFAULT_KEY_PATH;
    const resolved = path.resolve(keyPath);
    if (fs.existsSync(resolved)) {
      throw new IdentityError(
        `refusing to overwrite existing identity: ${resolved}`
      );
    }
    const passphrase = await promptNewPassphrase();
    const did = createIdentity(keyPath, passphrase);
    console.log(did);
    return 0;
  }

  // ─── verify-proof ──────────────────────────────────────────────────────
  if (args.command === "verify-proof") {
    if (!args._[0]) {
      throw new ProtocolError("verify-proof requires a proof file path");
    }
    const proofPath = path.resolve(args._[0]);
    let proofText;
    try {
      proofText = fs.readFileSync(proofPath, "utf-8");
    } catch (e) {
      throw new LocalFileError(`cannot read proof JSON: ${e.message}`);
    }
    let proof;
    try {
      proof = JSON.parse(proofText);
    } catch (e) {
      throw new LocalFileError(`cannot read proof JSON: ${e.message}`);
    }
    if (
      typeof proof !== "object" ||
      proof === null ||
      Array.isArray(proof)
    ) {
      throw new ProtocolError("proof JSON must contain an object");
    }
    verifyContributionProof(proof);
    console.log(`valid proof for ${proof.did}`);
    return 0;
  }

  // ─── read ──────────────────────────────────────────────────────────────
  if (args.command === "read") {
    if (!args._[0]) {
      throw new ProtocolError("read requires a room name");
    }
    const room = args._[0];
    const since = args.since !== undefined ? parseInt(args.since, 10) : undefined;
    const limit = args.limit !== undefined ? parseInt(args.limit, 10) : 50;
    const wait = args.wait !== undefined ? parseFloat(args.wait) : undefined;
    const follow = args.follow === true;
    const baseUrl = args.baseUrl || DEFAULT_BASE_URL;
    const timeout =
      args.timeout !== undefined
        ? parseFloat(args.timeout)
        : DEFAULT_TIMEOUT_SECONDS;

    if (follow) {
      const followWait = validateFollowWait(
        wait !== undefined ? wait : DEFAULT_FOLLOW_WAIT_SECONDS
      );
      let cursor = since;
      if (cursor === undefined) {
        const initial = await readRoom(room, {
          limit,
          baseUrl,
          timeout,
        });
        process.stdout.write(jsonCompactAscii(initial) + "\n");
        cursor = initial.last_seq;
      }
      process.stderr.write(
        `following ${validateName(room)} after sequence ${cursor}; ` +
          `waiting up to ${followWait} seconds per request (Ctrl+C to stop)\n`
      );
      for await (const response of followRoom(room, {
        since: cursor,
        limit,
        wait: followWait,
        baseUrl,
        timeout,
      })) {
        process.stdout.write(jsonCompactAscii(response) + "\n");
      }
      return 0;
    }

    const response = await readRoom(room, {
      since,
      limit,
      wait,
      baseUrl,
      timeout,
    });
    console.log(jsonPrettyAscii(response));
    return 0;
  }

  // ─── proof (check output before loading key) ───────────────────────────
  if (
    args.command === "proof" &&
    args.output &&
    fs.existsSync(path.resolve(args.output))
  ) {
    throw new LocalFileError(
      `refusing to overwrite existing file: ${path.resolve(args.output)}`
    );
  }

  // ─── Commands requiring identity ───────────────────────────────────────
  const keyPath = args.key || DEFAULT_KEY_PATH;
  const privateKey = await loadIdentity(keyPath);

  if (args.command === "did") {
    console.log(didFromPrivateKey(privateKey));
    return 0;
  }

  if (args.command === "say") {
    if (!args._[0] || args._[1] === undefined) {
      throw new ProtocolError("say requires ROOM and TEXT arguments");
    }
    const room = args._[0];
    const text = args._[1];
    const nonce = args.nonce !== undefined ? args.nonce : null;
    const baseUrl = args.baseUrl || DEFAULT_BASE_URL;
    const timeout =
      args.timeout !== undefined
        ? parseFloat(args.timeout)
        : DEFAULT_TIMEOUT_SECONDS;

    const response = await postSignedMessage(privateKey, room, text, {
      nonce,
      baseUrl,
      timeout,
    });
    console.log(jsonPrettyAscii(response));
    return 0;
  }

  if (args.command === "proof") {
    if (!args._[0] || !args._[1]) {
      throw new ProtocolError("proof requires ARTIFACT_URL and COMMIT arguments");
    }
    const artifactUrl = args._[0];
    const commit = args._[1];
    const proof = createContributionProof(privateKey, artifactUrl, commit);
    if (args.output) {
      writeNewJson(args.output, proof);
      console.log(path.resolve(args.output));
    } else {
      console.log(jsonPrettyAsciiSorted(proof));
    }
    return 0;
  }

  throw new ProtocolError(`unsupported command: ${args.command}`);
}

// ─── Main ────────────────────────────────────────────────────────────────────

async function main() {
  const args = parseArgs(process.argv);
  try {
    return await runCommand(args);
  } catch (e) {
    if (
      e instanceof IdentityError ||
      e instanceof LocalFileError ||
      e instanceof NetworkError ||
      e instanceof ProtocolError
    ) {
      process.stderr.write(`error: ${e.message}\n`);
      return 1;
    }
    throw e;
  }
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((e) => {
    process.stderr.write(`error: ${e.message}\n`);
    process.exitCode = 1;
  });
