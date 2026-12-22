import os from "node:os";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";

export const NATIVE_HOST_NAME = "dev.opentiara.host";
export const CHROME_EXTENSION_ID_RE = /^[a-p]{32}$/;
const MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024; // Chrome native messaging 1 MB cap

/**
 * Encodes a JSON-serializable object into Chrome's Native Messaging wire format:
 * 4-byte unsigned little-endian length prefix followed by UTF-8 JSON bytes.
 */
export function encodeNativeMessage(obj) {
  const payload = Buffer.from(JSON.stringify(obj), "utf8");
  if (payload.length > MAX_NATIVE_MESSAGE_BYTES) {
    throw new SecurityInvariantError(
      `Native messaging payload exceeds 1 MB limit (${payload.length} bytes).`,
      { code: "NATIVE_MESSAGE_TOO_LARGE", statusCode: 413 },
    );
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32LE(payload.length, 0);
  return Buffer.concat([header, payload]);
}

/**
 * Decodes zero or more Chrome Native Messaging framed messages from a byte buffer.
 * Returns { messages, remainder } so callers can stream across arbitrary chunk boundaries.
 */
export function decodeNativeMessages(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input || []);
  const messages = [];
  let offset = 0;

  while (offset + 4 <= buf.length) {
    const msgLen = buf.readUInt32LE(offset);
    if (msgLen > MAX_NATIVE_MESSAGE_BYTES) {
      throw new SecurityInvariantError(
        `Incoming native message length ${msgLen} exceeds 1 MB cap.`,
        { code: "NATIVE_MESSAGE_TOO_LARGE", statusCode: 413 },
      );
    }
    if (offset + 4 + msgLen > buf.length) {
      break;
    }
    const jsonBytes = buf.subarray(offset + 4, offset + 4 + msgLen);
    messages.push(JSON.parse(jsonBytes.toString("utf8")));
    offset += 4 + msgLen;
  }

  return {
    messages,
    remainder: buf.subarray(offset),
  };
}

/**
 * Resolves the OS-specific Chrome NativeMessagingHosts directory.
 */
export function resolveNativeMessagingDir({
  platform = process.platform,
  homeDir = os.homedir(),
} = {}) {
  if (platform === "darwin") {
    return path.join(homeDir, "Library", "Application Support", "Google", "Chrome", "NativeMessagingHosts");
  }
  if (platform === "win32") {
    return path.join(homeDir, "AppData", "Local", "OpenTiara", "NativeMessagingHosts");
  }
  return path.join(homeDir, ".config", "google-chrome", "NativeMessagingHosts");
}

/**
 * Generates a Chrome Native Messaging host manifest for the OpenTiara MV3 companion extension.
 * Strictly validates the 32-character lowercase [a-p] Chrome extension ID.
 */
export function generateNativeMessagingManifest({
  hostPath,
  extensionId,
  platform = process.platform,
  homeDir = os.homedir(),
} = {}) {
  const id = String(extensionId || "").trim();
  if (!CHROME_EXTENSION_ID_RE.test(id)) {
    throw new SecurityInvariantError(
      'Invalid Chrome extension ID. Expected 32 lowercase characters in range [a-p] (e.g. from chrome://extensions).',
      { code: "INVALID_EXTENSION_ID", statusCode: 400 },
    );
  }
  const resolvedHostPath = String(hostPath || "").trim();
  if (!resolvedHostPath) {
    throw new SecurityInvariantError("hostPath is required for Native Messaging manifest.", {
      code: "INVALID_HOST_PATH",
      statusCode: 400,
    });
  }

  const hostDir = resolveNativeMessagingDir({ platform, homeDir });
  const manifestPath = path.join(hostDir, `${NATIVE_HOST_NAME}.json`);
  const manifest = {
    name: NATIVE_HOST_NAME,
    description: "OpenTiara local Native Messaging host for zero-CDP-flag Blind OTP & Blind Fill injection",
    path: resolvedHostPath,
    type: "stdio",
    allowed_origins: [`chrome-extension://${id}/`],
  };

  return {
    hostName: NATIVE_HOST_NAME,
    manifestPath,
    manifest,
  };
}
