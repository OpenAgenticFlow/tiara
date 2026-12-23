#!/usr/bin/env node
/**
 * Zero-dependency deterministic ZIP packager for the OpenTiara Chrome MV3 Companion Extension.
 * Verifies all MV3 minimal-permission and zero-leak invariants before emitting a reproducible
 * PKZIP archive (fixed DOS timestamp 1980-01-01) ready for GitHub Releases & SLSA provenance.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SOURCE_DIR = path.resolve(__dirname, "../extensions/chrome");
const EXPECTED_PERMISSIONS = ["activeTab", "nativeMessaging", "scripting"];
const EXTENSION_FILES = ["manifest.json", "background.js", "README.md"];

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  if (typeof zlib.crc32 === "function") {
    return zlib.crc32(buf) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildDeterministicZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Fixed DOS date/time: 1980-01-01 00:00:00 -> time=0, date=0x0021
  const dosTime = 0x0000;
  const dosDate = 0x0021;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const compressedBuf = zlib.deflateRawSync(rawBuf, { level: 9 });
    const checksum = crc32(rawBuf);

    // Local file header (30 bytes + name)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // local file header signature
    localHeader.writeUInt16LE(20, 4); // version needed to extract (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // compression method: deflate
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressedBuf.length, 18);
    localHeader.writeUInt32LE(rawBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra length

    localParts.push(localHeader, nameBuf, compressedBuf);

    // Central directory header (46 bytes + name)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // central file header signature
    centralHeader.writeUInt16LE(0x0314, 4); // version made by: Unix, 2.0
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHeader.writeUInt16LE(8, 10); // deflate
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressedBuf.length, 20);
    centralHeader.writeUInt32LE(rawBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra len
    centralHeader.writeUInt16LE(0, 32); // comment len
    centralHeader.writeUInt16LE(0, 34); // disk number
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38); // external attrs (rw-r--r--)
    centralHeader.writeUInt32LE(offset, 42); // relative offset of local header

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressedBuf.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // EOCD signature
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // start disk
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

export function verifyChromeExtensionSource(sourceDir = DEFAULT_SOURCE_DIR) {
  const manifestPath = path.join(sourceDir, "manifest.json");
  const bgPath = path.join(sourceDir, "background.js");

  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing manifest.json in ${sourceDir}`);
  }
  if (!fs.existsSync(bgPath)) {
    throw new Error(`Missing background.js in ${sourceDir}`);
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
  }
  if (JSON.stringify(manifest.permissions) !== JSON.stringify(EXPECTED_PERMISSIONS)) {
    throw new Error(
      `MV3 permission invariant violated: expected ${JSON.stringify(EXPECTED_PERMISSIONS)}, got ${JSON.stringify(manifest.permissions)}`,
    );
  }
  if (manifest.host_permissions && manifest.host_permissions.length > 0) {
    throw new Error("MV3 invariant violated: host_permissions must not be declared.");
  }

  const bgSource = fs.readFileSync(bgPath, "utf8");
  if (/console\.log\s*\(/.test(bgSource)) {
    throw new Error("MV3 zero-leak invariant violated: background.js must not call console.log().");
  }
  if (!bgSource.includes("DOM_ORIGIN_MISMATCH") || !bgSource.includes("new URL(activeTab.url).origin")) {
    throw new Error("MV3 origin-pinning invariant violated: background.js missing DOM_ORIGIN_MISMATCH or origin guard.");
  }

  return { manifest, files: EXTENSION_FILES.filter((f) => fs.existsSync(path.join(sourceDir, f))) };
}

export function packageChromeExtension({
  sourceDir = DEFAULT_SOURCE_DIR,
  outPath,
} = {}) {
  if (!outPath) {
    throw new Error("outPath is required for packageChromeExtension.");
  }
  const { manifest, files } = verifyChromeExtensionSource(sourceDir);
  const entries = files.map((name) => ({
    name,
    data: fs.readFileSync(path.join(sourceDir, name)),
  }));

  const zipBuf = buildDeterministicZip(entries);
  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.writeFileSync(outPath, zipBuf);

  return {
    outPath: path.resolve(outPath),
    bytes: zipBuf.length,
    version: manifest.version,
    files,
  };
}

function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--out" && argv[i + 1]) {
      out.out = argv[++i];
    } else if (a === "--tag" && argv[i + 1]) {
      out.tag = argv[++i];
    } else if (a === "--source-dir" && argv[i + 1]) {
      out.sourceDir = argv[++i];
    }
  }
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseCliArgs(process.argv.slice(2));
  const tag = args.tag || "dev";
  const outPath = args.out || `opentiara-chrome-extension-${tag}.zip`;
  const result = packageChromeExtension({
    sourceDir: args.sourceDir || DEFAULT_SOURCE_DIR,
    outPath,
  });
  console.log(
    `Packaged OpenTiara MV3 Chrome Extension v${result.version} (${result.files.join(", ")}) -> ${result.outPath} (${result.bytes} bytes)`,
  );
}
