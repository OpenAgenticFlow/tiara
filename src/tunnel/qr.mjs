/**
 * Zero-dependency ISO/IEC 18004 QR Code Byte-mode encoder (Versions 1–10,
 * Error Correction Level L, up to 271 UTF-8 bytes) with compact Unicode
 * half-block terminal rendering for instant iPhone / Android pairing.
 */

const VERSION_SPECS = [
  null,
  { totalData: 19, ecPerBlock: 7, blocks: [[1, 19]], align: [] },
  { totalData: 34, ecPerBlock: 10, blocks: [[1, 34]], align: [6, 18] },
  { totalData: 55, ecPerBlock: 15, blocks: [[1, 55]], align: [6, 22] },
  { totalData: 80, ecPerBlock: 20, blocks: [[1, 80]], align: [6, 26] },
  { totalData: 108, ecPerBlock: 26, blocks: [[1, 108]], align: [6, 30] },
  { totalData: 136, ecPerBlock: 18, blocks: [[2, 68]], align: [6, 34] },
  { totalData: 156, ecPerBlock: 20, blocks: [[2, 78]], align: [6, 22, 38], versionBits: 0x07c94 },
  { totalData: 194, ecPerBlock: 24, blocks: [[2, 97]], align: [6, 24, 42], versionBits: 0x085bc },
  { totalData: 232, ecPerBlock: 30, blocks: [[2, 116]], align: [6, 26, 46], versionBits: 0x09a99 },
  {
    totalData: 274,
    ecPerBlock: 18,
    blocks: [
      [2, 68],
      [2, 69],
    ],
    align: [6, 28, 50],
    versionBits: 0x0a4d3,
  },
];

// ISO 18004 Format Information for ECC Level L (01) + Mask 0 (000) XOR 0x5412
const FORMAT_BITS_L_MASK0 = 0x77c4;

// Precompute GF(256) exp/log tables with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(dataBytes, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (const byte of dataBytes) {
    const factor = byte ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j += 1) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function chooseVersion(byteLen) {
  for (let v = 1; v < VERSION_SPECS.length; v += 1) {
    const countBits = v <= 9 ? 8 : 16;
    const capacityBits = VERSION_SPECS[v].totalData * 8;
    const neededBits = 4 + countBits + byteLen * 8;
    if (neededBits <= capacityBits) return v;
  }
  throw new Error(`QR payload too long (${byteLen} bytes; max 271 bytes supported).`);
}

function buildCodewords(bytes, version) {
  const spec = VERSION_SPECS[version];
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100) + byte length + payload bytes
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);

  const totalDataBits = spec.totalData * 8;
  const terminator = Math.min(4, totalDataBits - bits.length);
  pushBits(0, terminator);
  while (bits.length % 8 !== 0) bits.push(0);

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j += 1) b = (b << 1) | bits[i + j];
    data.push(b);
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (data.length < spec.totalData) {
    data.push(padBytes[padIdx % 2]);
    padIdx += 1;
  }

  // Split into RS blocks and interleave data + EC codewords
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const [count, blockLen] of spec.blocks) {
    for (let i = 0; i < count; i += 1) {
      const slice = data.slice(offset, offset + blockLen);
      offset += blockLen;
      dataBlocks.push(slice);
      ecBlocks.push(rsRemainder(slice, spec.ecPerBlock));
    }
  }

  const out = [];
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const ec of ecBlocks) {
      out.push(ec[i]);
    }
  }
  return out;
}

export function encodeQrMatrix(text) {
  const bytes = Buffer.from(String(text ?? ""), "utf8");
  const version = chooseVersion(bytes.length);
  const spec = VERSION_SPECS[version];
  const size = 21 + 4 * (version - 1);

  const modules = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunction = Array.from({ length: size }, () => new Uint8Array(size));

  const setFunc = (r, c, dark) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    modules[r][c] = dark ? 1 : 0;
    isFunction[r][c] = 1;
  };

  const drawFinder = (top, left) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (onBorder || inCenter));
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const centers = spec.align;
  for (const r of centers) {
    for (const c of centers) {
      if (isFunction[r][c]) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r + dr, c + dc, dist === 0 || dist === 2);
        }
      }
    }
  }

  // Dark module
  setFunc(size - 8, 8, true);

  // Reserve format info areas
  for (let i = 0; i <= 8; i += 1) {
    if (!isFunction[8][i]) setFunc(8, i, false);
    if (!isFunction[i][8]) setFunc(i, 8, false);
  }
  for (let i = size - 8; i < size; i += 1) {
    if (!isFunction[8][i]) setFunc(8, i, false);
    if (!isFunction[i][8]) setFunc(i, 8, false);
  }

  // Version info areas (versions 7–10)
  if (spec.versionBits) {
    for (let i = 0; i < 18; i += 1) {
      const bit = ((spec.versionBits >>> i) & 1) === 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFunc(r, c, bit);
      setFunc(c, r, bit);
    }
  }

  // Place data + EC bits in zigzag order with Mask 0 ((r + c) % 2 === 0)
  const codewords = buildCodewords(bytes, version);
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) col -= 1;
    for (let step = 0; step < size; step += 1) {
      const row = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = col - dx;
        if (isFunction[row][c]) continue;
        let dark = false;
        if (bitIdx < totalBits) {
          const byte = codewords[bitIdx >>> 3];
          dark = ((byte >>> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx += 1;
        }
        if ((row + c) % 2 === 0) dark = !dark;
        modules[row][c] = dark ? 1 : 0;
      }
    }
    upward = !upward;
  }

  // Write Format Info bits (ECC L, Mask 0)
  for (let i = 0; i < 15; i += 1) {
    const bit = ((FORMAT_BITS_L_MASK0 >>> i) & 1) === 1;
    if (i < 6) setFunc(i, 8, bit);
    else if (i < 8) setFunc(i + 1, 8, bit);
    else setFunc(size - 15 + i, 8, bit);

    if (i < 8) setFunc(8, size - 1 - i, bit);
    else if (i < 9) setFunc(8, 15 - i, bit);
    else setFunc(8, 14 - i, bit);
  }

  return { version, size, modules };
}

/**
 * Renders a compact, scannable QR code using Unicode half-block characters
 * (inverted for dark terminal backgrounds with a 2-module white quiet zone).
 */
export function renderTerminalQr(text, { quiet = 2 } = {}) {
  const { size, modules } = encodeQrMatrix(text);
  const full = size + quiet * 2;
  const isDark = (r, c) => {
    const mr = r - quiet;
    const mc = c - quiet;
    if (mr < 0 || mr >= size || mc < 0 || mc >= size) return false;
    return modules[mr][mc] === 1;
  };

  const lines = [];
  for (let r = 0; r < full; r += 2) {
    let row = "";
    for (let c = 0; c < full; c += 1) {
      // Invert so light quiet zone renders bright on dark terminals
      const topLight = !isDark(r, c);
      const bottomLight = r + 1 < full ? !isDark(r + 1, c) : true;
      if (topLight && bottomLight) row += "█";
      else if (topLight && !bottomLight) row += "▀";
      else if (!topLight && bottomLight) row += "▄";
      else row += " ";
    }
    lines.push(row);
  }
  return lines.join("\n");
}
