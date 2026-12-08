// In-browser port of a subset of DPDP Gate's deterministic detectors, for the playground.
// Same validation as the gateway (Verhoeff, Luhn, GSTIN mod-36, PAN holder type).
// Nothing typed into the page leaves the browser.

const D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

export function verhoeff(digits) {
  let c = 0;
  [...digits].reverse().forEach((ch, i) => { c = D[c][P[i % 8][+ch]]; });
  return c === 0;
}

export function luhn(digits) {
  let sum = 0;
  [...digits].reverse().forEach((ch, i) => {
    let d = +ch;
    if (i % 2) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  });
  return digits.length > 1 && sum % 10 === 0;
}

const B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
export function gstin(g) {
  let t = 0;
  for (let i = 0; i < 14; i++) {
    const v = B36.indexOf(g[i]) * (i % 2 ? 2 : 1);
    t += Math.floor(v / 36) + (v % 36);
  }
  return B36[(36 - (t % 36)) % 36] === g[14];
}

const UPI_HANDLES = new Set(["okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl",
  "paytm", "upi", "apl", "yapl", "ptyes", "ptaxis", "pthdfc", "ptsbi", "icici", "hdfcbank",
  "sbi", "axisbank", "kotak", "barodampay", "freecharge", "jupiteraxis", "fbl", "idfcbank"]);

const PAN = "[A-Z]{3}[ABCFGHLJPT][A-Z]\\d{4}[A-Z]";

// action follows the DPDP pack defaults: identifiers tokenise, secrets block.
const RULES = [
  { label: "SECRET", category: "Credential", action: "block",
    re: /(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])/g },
  { label: "EMAIL", category: "Contact", action: "tokenise",
    re: /(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])/g },
  { label: "UPI", category: "Financial", action: "tokenise",
    re: /(?<![\w.+\-@])[A-Za-z0-9][A-Za-z0-9._-]{1,255}@([A-Za-z][A-Za-z0-9]{1,63})(?![\w@-]|\.\w)/g,
    ok: (m) => UPI_HANDLES.has(m[1].toLowerCase()) },
  { label: "GSTIN", category: "Business identifier", action: "tokenise",
    re: new RegExp(`(?<![A-Za-z0-9])\\d{2}${PAN}[1-9A-Z]Z[0-9A-Z](?![A-Za-z0-9])`, "g"),
    ok: (m) => gstin(m[0]) },
  { label: "PAN", category: "Government ID", action: "tokenise",
    re: new RegExp(`(?<![A-Za-z0-9])${PAN}(?![A-Za-z0-9])`, "g") },
  { label: "IFSC", category: "Financial", action: "tokenise",
    re: /(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])/g },
  { label: "CARD", category: "Financial", action: "tokenise",
    re: /(?<!\d)(?<!\d[ -])\d(?:[ -]?\d){12,18}(?![ -]?\d)/g,
    ok: (m) => { const d = m[0].replace(/[ -]/g, ""); return /^[2-6]/.test(d) && luhn(d); } },
  { label: "AADHAAR", category: "Government ID", action: "tokenise",
    re: /(?<!\d)(?<!\d[ -])[2-9]\d{3}([ -]?)\d{4}\1\d{4}(?![ -]?\d)/g,
    ok: (m) => verhoeff(m[0].replace(/[ -]/g, "")) },
  { label: "PHONE", category: "Contact", action: "tokenise",
    re: /(?<![\d+])(?<!\d[ -])(?:\+91[ -]?|91[ -]|0)?[6-9]\d{4}[ -]?\d{5}(?![ -]?\d)/g },
];

/** Find identifiers. Earlier rules win overlaps (same idea as the gateway's resolver). */
export function scan(text) {
  const found = [];
  for (const r of RULES) {
    for (const m of text.matchAll(r.re)) {
      if (r.ok && !r.ok(m)) continue;
      const s = m.index, e = s + m[0].length;
      if (found.some((f) => s < f.end && e > f.start)) continue;
      found.push({ start: s, end: e, value: m[0], label: r.label, category: r.category, action: r.action });
    }
  }
  return found.sort((a, b) => a.start - b.start);
}

/** Replace findings with consistent placeholders like [AADHAAR_1]; returns parts for rendering. */
export function tokenise(text, findings) {
  const vault = new Map(), counts = {}, parts = [];
  let at = 0;
  for (const f of findings) {
    const key = f.label + ":" + f.value.replace(/[ -]/g, "").toUpperCase();
    if (!vault.has(key)) {
      counts[f.label] = (counts[f.label] || 0) + 1;
      vault.set(key, { token: `[${f.label}_${counts[f.label]}]`, value: f.value });
    }
    parts.push({ text: text.slice(at, f.start) });
    parts.push({ ...f, token: vault.get(key).token });
    at = f.end;
  }
  parts.push({ text: text.slice(at) });
  return { parts, vault: [...vault.values()] };
}
