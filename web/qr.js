// Lightweight Pure-JS QR Code SVG Generator (Byte mode, ECC Level L, Versions 1-6)
(function (global) {
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP[LOG[a] + LOG[b]];
  }

  function polyMul(p, q) {
    const out = new Uint8Array(p.length + q.length - 1);
    for (let i = 0; i < p.length; i++) {
      for (let j = 0; j < q.length; j++) {
        out[i + j] ^= gfMul(p[i], q[j]);
      }
    }
    return out;
  }

  function rsGenerator(ecLen) {
    let g = new Uint8Array([1]);
    for (let i = 0; i < ecLen; i++) {
      g = polyMul(g, new Uint8Array([1, EXP[i]]));
    }
    return g;
  }

  function rsRemainder(data, ecLen) {
    const gen = rsGenerator(ecLen);
    const msg = new Uint8Array(data.length + ecLen);
    msg.set(data);
    for (let i = 0; i < data.length; i++) {
      const factor = msg[i];
      if (factor !== 0) {
        for (let j = 0; j < gen.length; j++) {
          msg[i + j] ^= gfMul(gen[j], factor);
        }
      }
    }
    return msg.slice(data.length);
  }

  // Version specs for ECC Level L (single block versions 1..5, 2 blocks for v6)
  const SPECS = [
    null,
    { size: 21, dataCw: 19, ecCw: 7, align: [] },
    { size: 25, dataCw: 34, ecCw: 10, align: [6, 18] },
    { size: 29, dataCw: 55, ecCw: 15, align: [6, 22] },
    { size: 33, dataCw: 80, ecCw: 20, align: [6, 26] },
    { size: 37, dataCw: 108, ecCw: 26, align: [6, 30] },
  ];

  function encodeQr(text) {
    const bytes = new TextEncoder().encode(String(text || ""));
    let ver = 1;
    while (ver < SPECS.length && bytes.length + 3 > SPECS[ver].dataCw) ver++;
    if (ver >= SPECS.length) ver = SPECS.length - 1;
    const spec = SPECS[ver];
    const maxBytes = spec.dataCw - 2;
    const payload = bytes.slice(0, maxBytes);

    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    pushBits(0b0100, 4); // Byte mode
    pushBits(payload.length, 8);
    for (const b of payload) pushBits(b, 8);
    pushBits(0, Math.min(4, spec.dataCw * 8 - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);

    const data = new Uint8Array(spec.dataCw);
    for (let i = 0; i < bits.length / 8; i++) {
      let v = 0;
      for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
      data[i] = v;
    }
    const pads = [0xec, 0x11];
    for (let i = bits.length / 8, p = 0; i < spec.dataCw; i++, p++) {
      data[i] = pads[p & 1];
    }

    const ec = rsRemainder(data, spec.ecCw);
    const codewords = new Uint8Array(data.length + ec.length);
    codewords.set(data);
    codewords.set(ec, data.length);

    const n = spec.size;
    const grid = Array.from({ length: n }, () => new Int8Array(n));
    const fixed = Array.from({ length: n }, () => new Uint8Array(n));

    const setMod = (r, c, val, isFixed = true) => {
      if (r < 0 || c < 0 || r >= n || c >= n) return;
      grid[r][c] = val ? 1 : 0;
      if (isFixed) fixed[r][c] = 1;
    };

    const drawFinder = (r0, c0) => {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const rr = r0 + r, cc = c0 + c;
          if (rr < 0 || cc < 0 || rr >= n || cc >= n) continue;
          const on = (r >= 0 && r <= 6 && c >= 0 && c <= 6) &&
            (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
          setMod(rr, cc, on, true);
        }
      }
    };

    drawFinder(0, 0);
    drawFinder(0, n - 7);
    drawFinder(n - 7, 0);

    for (let i = 8; i < n - 8; i++) {
      setMod(6, i, i % 2 === 0, true);
      setMod(i, 6, i % 2 === 0, true);
    }

    if (spec.align.length) {
      for (const r0 of spec.align) {
        for (const c0 of spec.align) {
          if (fixed[r0][c0]) continue;
          for (let r = -2; r <= 2; r++) {
            for (let c = -2; c <= 2; c++) {
              const on = Math.max(Math.abs(r), Math.abs(c)) !== 1;
              setMod(r0 + r, c0 + c, on, true);
            }
          }
        }
      }
    }

    // Reserve format info + dark module
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        fixed[8][i] = 1;
        fixed[i][8] = 1;
      }
    }
    for (let i = n - 8; i < n; i++) {
      fixed[8][i] = 1;
      fixed[i][8] = 1;
    }
    setMod(n - 8, 8, 1, true);

    // Place data bits with mask 0 ((r + c) % 2 === 0)
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    for (let col = n - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      const upward = (((n - 1 - col) >> 1) & 1) === 0;
      for (let step = 0; step < n; step++) {
        const r = upward ? n - 1 - step : step;
        for (let dc = 0; dc < 2; dc++) {
          const c = col - dc;
          if (fixed[r][c]) continue;
          let bit = 0;
          if (bitIdx < totalBits) {
            bit = (codewords[bitIdx >> 3] >>> (7 - (bitIdx & 7))) & 1;
            bitIdx++;
          }
          if ((r + c) % 2 === 0) bit ^= 1;
          grid[r][c] = bit;
        }
      }
    }

    // Format info for ECC L (01) + Mask 0 (000) -> 0x77c4 (111011111000100)
    const fmt = 0x77c4;
    const fBit = (i) => (fmt >>> i) & 1;
    const coordsA = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
    const coordsB = [[n-1,8],[n-2,8],[n-3,8],[n-4,8],[n-5,8],[n-6,8],[n-7,8],[8,n-8],[8,n-7],[8,n-6],[8,n-5],[8,n-4],[8,n-3],[8,n-2],[8,n-1]];
    for (let i = 0; i < 15; i++) {
      const bit = fBit(14 - i);
      grid[coordsA[i][0]][coordsA[i][1]] = bit;
      grid[coordsB[i][0]][coordsB[i][1]] = bit;
    }

    return grid;
  }

  function renderQrSvg(text, sizePx = 112) {
    const grid = encodeQr(text);
    const n = grid.length;
    const quiet = 2;
    const total = n + quiet * 2;
    let paths = "";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (grid[r][c]) {
          paths += `M${c + quiet},${r + quiet}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${sizePx}" height="${sizePx}" shape-rendering="crispEdges" role="img" aria-label="ProofPass QR"><rect width="${total}" height="${total}" rx="2" fill="#FFFFFF"/><path d="${paths}" fill="#090D1F"/></svg>`;
  }

  global.ProofPassQR = { renderSvg: renderQrSvg, encode: encodeQr };
})(window);
