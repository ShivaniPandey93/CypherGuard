/**
 * Server-side password engine — ported 1:1 from the frontend's
 * `src/lib/password.ts` so scoring/entropy/checks/hash-id logic
 * stays identical between client and server.
 *
 * IMPORTANT: this module must never log, persist, or forward the
 * raw `pw` argument anywhere. Callers must only persist the
 * derived metadata (score, entropy, booleans, etc.), never the
 * password itself.
 */

export type StrengthLevel = "Very Weak" | "Weak" | "Moderate" | "Strong" | "Very Strong";

export const STRENGTH_ORDER: StrengthLevel[] = [
  "Very Weak",
  "Weak",
  "Moderate",
  "Strong",
  "Very Strong",
];

export function levelFromScore(score: number): StrengthLevel {
  if (score < 20) return "Very Weak";
  if (score < 40) return "Weak";
  if (score < 65) return "Moderate";
  if (score < 85) return "Strong";
  return "Very Strong";
}

const COMMON_PASSWORDS = [
  "password",
  "123456",
  "123456789",
  "qwerty",
  "12345678",
  "111111",
  "1234567890",
  "letmein",
  "welcome",
  "admin",
  "iloveyou",
  "monkey",
  "dragon",
  "football",
  "abc123",
  "password1",
  "qwerty123",
  "sunshine",
  "princess",
  "login",
];

const DICTIONARY_WORDS = [
  "love",
  "money",
  "summer",
  "winter",
  "secret",
  "shadow",
  "master",
  "hello",
  "server",
  "system",
  "hunter",
  "orange",
  "purple",
  "silver",
  "coffee",
  "guitar",
  "rocket",
  "tiger",
  "eagle",
  "ninja",
  "school",
  "college",
  "cyber",
  "security",
  "student",
  "india",
  "welcome",
  "admin",
  "dragon",
  "monkey",
  "football",
  "baseball",
  "computer",
  "internet",
  "sunshine",
  "princess",
  "flower",
  "garden",
  "family",
];

const SEQUENCES = [
  "abcdefghijklmnopqrstuvwxyz",
  "0123456789",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
];

export type CheckStatus = "pass" | "warning" | "fail" | "info";

export interface AnalysisCheck {
  id: string;
  label: string;
  value: string;
  status: CheckStatus;
  detail: string;
}

export interface PasswordAnalysis {
  score: number;
  level: StrengthLevel;
  entropy: number;
  crackTime: string;
  checks: AnalysisCheck[];
  recommendations: string[];
  composition: { uppercase: number; lowercase: number; numbers: number; symbols: number };
  isCommon: boolean;
  dictHitCount: number;
}

function longestSequence(pw: string): number {
  const lower = pw.toLowerCase();
  let best = 0;
  for (const seq of SEQUENCES) {
    for (let i = 0; i < lower.length; i++) {
      for (let len = 3; len <= lower.length - i; len++) {
        const chunk = lower.slice(i, i + len);
        const rev = chunk.split("").reverse().join("");
        if (seq.includes(chunk) || seq.includes(rev)) best = Math.max(best, len);
        else break;
      }
    }
  }
  return best;
}

function longestRepeat(pw: string): number {
  let best = 0;
  let run = 1;
  for (let i = 1; i < pw.length; i++) {
    run = pw[i] === pw[i - 1] ? run + 1 : 1;
    best = Math.max(best, run);
  }
  return pw.length ? Math.max(best, 1) : 0;
}

export function formatCrackTime(seconds: number): string {
  if (!isFinite(seconds)) return "effectively forever";
  if (seconds < 1) return "instantly";
  const s = seconds;

  const minute = 60,
    hour = 3600,
    day = 86400,
    year = 31557600;
  if (s < minute) return `${Math.round(s)} seconds`;
  if (s < hour) return `${Math.round(s / minute)} minutes`;
  if (s < day) return `${Math.round(s / hour)} hours`;
  if (s < year) return `${Math.round(s / day)} days`;
  const years = s / year;
  if (years < 1000) return `${Math.round(years)} years`;
  if (years < 1e6) return `${Math.round(years / 1000)} thousand years`;
  if (years < 1e9) return `${Math.round(years / 1e6)} million years`;
  if (years < 1e12) return `${Math.round(years / 1e9)} billion years`;
  return "trillions of years";
}

/**
 * Scores a password. `pw` is used only in-process and must never be
 * logged or persisted by callers — only the returned metadata is
 * safe to store.
 */
export function analyzePassword(pw: string): PasswordAnalysis {
  const length = pw.length;
  const upper = (pw.match(/[A-Z]/g) ?? []).length;
  const lower = (pw.match(/[a-z]/g) ?? []).length;
  const digits = (pw.match(/[0-9]/g) ?? []).length;
  const symbols = (pw.match(/[^A-Za-z0-9]/g) ?? []).length;
  const unique = new Set(pw).size;

  let pool = 0;
  if (upper) pool += 26;
  if (lower) pool += 26;
  if (digits) pool += 10;
  if (symbols) pool += 33;
  const entropy = length && pool ? +(length * Math.log2(pool)).toFixed(1) : 0;

  const lowerPw = pw.toLowerCase();
  const isCommon = COMMON_PASSWORDS.includes(lowerPw);
  const dictHits = DICTIONARY_WORDS.filter((w) => lowerPw.includes(w));
  const repeat = longestRepeat(pw);
  const seq = longestSequence(pw);

  let score = 0;
  score += Math.min(38, length * 2.8);
  score += [upper, lower, digits, symbols].filter(Boolean).length * 9;
  score += Math.min(14, (unique / Math.max(1, length)) * 14);
  score += Math.min(14, entropy / 7);
  if (isCommon) score -= 55;
  if (dictHits.length) score -= 10 + dictHits.length * 4;
  if (repeat >= 3) score -= repeat * 4;
  if (seq >= 3) score -= seq * 4;
  if (length < 8) score -= 18;
  score = Math.max(0, Math.min(100, Math.round(score)));
  if (isCommon) score = Math.min(score, 12);

  const guessesPerSecond = 1e10;
  const crackTime = formatCrackTime(Math.pow(2, entropy) / 2 / guessesPerSecond);

  const checks: AnalysisCheck[] = [
    {
      id: "length",
      label: "Length",
      value: `${length} chars`,
      status: length >= 16 ? "pass" : length >= 12 ? "warning" : "fail",
      detail:
        length >= 16
          ? "Excellent length — brute force is impractical."
          : length >= 12
            ? "Decent, but 16+ characters is much safer."
            : "Too short. Aim for at least 12–16 characters.",
    },
    {
      id: "upper",
      label: "Uppercase Letters",
      value: String(upper),
      status: upper >= 2 ? "pass" : upper === 1 ? "warning" : "fail",
      detail: upper ? "Mixed case widens the search space." : "Add uppercase letters (A–Z).",
    },
    {
      id: "lower",
      label: "Lowercase Letters",
      value: String(lower),
      status: lower >= 2 ? "pass" : lower === 1 ? "warning" : "fail",
      detail: lower ? "Lowercase characters present." : "Add lowercase letters (a–z).",
    },
    {
      id: "numbers",
      label: "Numbers",
      value: String(digits),
      status: digits >= 2 ? "pass" : digits === 1 ? "warning" : "fail",
      detail: digits ? "Digits detected." : "Add digits (0–9), but not only at the end.",
    },
    {
      id: "symbols",
      label: "Symbols",
      value: String(symbols),
      status: symbols >= 2 ? "pass" : symbols === 1 ? "warning" : "fail",
      detail: symbols ? "Symbols add ~33 characters to the pool." : "Add symbols like !@#$%^&*.",
    },
    {
      id: "dictionary",
      label: "Dictionary Words",
      value: dictHits.length ? dictHits.slice(0, 3).join(", ") : "None found",
      status: dictHits.length ? "warning" : "pass",
      detail: dictHits.length
        ? "Dictionary words fall fast to wordlist attacks."
        : "No obvious dictionary words detected.",
    },
    {
      id: "common",
      label: "Common Password",
      value: isCommon ? "Breached list match" : "Not in top list",
      status: isCommon ? "fail" : "pass",
      detail: isCommon
        ? "This password appears in public breach lists — change it now."
        : "Not found in the common-password sample list.",
    },
    {
      id: "repeat",
      label: "Repeated Characters",
      value: repeat >= 3 ? `Run of ${repeat}` : `${unique}/${length} unique`,
      status: repeat >= 3 ? "warning" : "pass",
      detail:
        repeat >= 3
          ? "Repeated runs like 'aaa' reduce real entropy."
          : "Good character variety, no long repeats.",
    },
    {
      id: "sequential",
      label: "Sequential Patterns",
      value: seq >= 3 ? `Sequence of ${seq}` : "None",
      status: seq >= 3 ? "warning" : "pass",
      detail:
        seq >= 3
          ? "Patterns like 'abc' or 'qwerty' are guessed early."
          : "No keyboard or alphabet runs found.",
    },
    {
      id: "entropy",
      label: "Entropy",
      value: `${entropy} bits`,
      status: entropy >= 90 ? "pass" : entropy >= 60 ? "warning" : "fail",
      detail: "Estimated as length × log2(character pool).",
    },
    {
      id: "resistance",
      label: "Estimated Resistance",
      value: crackTime,
      status: entropy >= 90 ? "pass" : entropy >= 60 ? "warning" : "fail",
      detail: "Offline attack at 10 billion guesses per second.",
    },
  ];

  const recommendations: string[] = [];
  if (length < 16) recommendations.push("Increase password length to at least 16 characters.");
  if (!symbols) recommendations.push("Add symbols such as ! @ # $ % ^ & * to widen the pool.");
  if (!digits) recommendations.push("Mix in digits away from the start and end.");
  if (!upper || !lower) recommendations.push("Use both uppercase and lowercase letters.");
  if (unique < length * 0.7) recommendations.push("Use more unique characters — avoid repetition.");
  if (dictHits.length) recommendations.push("Remove dictionary words or break them up.");
  if (seq >= 3) recommendations.push("Avoid keyboard or alphabet sequences like 'qwerty' / 'abc'.");
  if (isCommon) recommendations.push("This password is publicly known — replace it immediately.");
  if (entropy < 90)
    recommendations.push("Consider a 5–6 word passphrase — easy to remember, hard to crack.");
  if (!recommendations.length)
    recommendations.push("Strong password. Store it in a password manager and enable MFA.");

  return {
    score,
    level: levelFromScore(score),
    entropy,
    crackTime,
    checks,
    recommendations,
    composition: { uppercase: upper, lowercase: lower, numbers: digits, symbols },
    isCommon,
    dictHitCount: dictHits.length,
  };
}

/* ---------- Hash identification ---------- */

export interface HashMatch {
  algorithm: string;
  confidence: number;
  note: string;
}

export interface HashResult {
  input: string;
  length: number;
  charset: string;
  matches: HashMatch[];
  explanation: string;
}

export function identifyHash(raw: string): HashResult | null {
  const value = raw.trim();
  if (!value) return null;
  const length = value.length;
  const isHex = /^[a-fA-F0-9]+$/.test(value);
  const isBase64 = /^[A-Za-z0-9+/=._$]+$/.test(value);
  const matches: HashMatch[] = [];
  let explanation = "";

  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(value)) {
    matches.push({
      algorithm: "bcrypt",
      confidence: 99,
      note: "Modular crypt prefix $2a/$2b/$2y with cost factor.",
    });
    explanation =
      "bcrypt strings encode the algorithm version, cost factor and a 22-character base64 salt followed by the digest.";
  } else if (/^\$argon2(id|i|d)\$/.test(value)) {
    matches.push({
      algorithm: "Argon2",
      confidence: 99,
      note: "PHC string with memory, time and parallelism parameters.",
    });
    explanation = "Argon2 is the modern memory-hard KDF and stores its parameters (m, t, p) inline.";
  } else if (/^\$6\$/.test(value)) {
    matches.push({ algorithm: "SHA-512 crypt", confidence: 95, note: "Unix crypt $6$ format." });
    explanation = "Linux /etc/shadow entry using SHA-512 crypt with a salt.";
  } else if (/^\$5\$/.test(value)) {
    matches.push({ algorithm: "SHA-256 crypt", confidence: 95, note: "Unix crypt $5$ format." });
    explanation = "Linux /etc/shadow entry using SHA-256 crypt with a salt.";
  } else if (/^\$1\$/.test(value)) {
    matches.push({ algorithm: "MD5 crypt", confidence: 93, note: "Legacy Unix crypt $1$ format." });
    explanation = "Legacy MD5-crypt hash — considered broken for password storage.";
  } else if (/^\$P\$/.test(value) || /^\$H\$/.test(value)) {
    matches.push({
      algorithm: "phpass (WordPress/Drupal)",
      confidence: 92,
      note: "Portable PHP password hashing framework, $P$/$H$ prefix.",
    });
    explanation = "phpass is used by WordPress, older Drupal and phpBB installs.";
  } else if (/^\$pbkdf2(-sha\d+)?\$/.test(value) || value.startsWith("pbkdf2_sha256$")) {
    matches.push({
      algorithm: "PBKDF2",
      confidence: 96,
      note: "Iteration count encoded in the string.",
    });
    explanation = "PBKDF2 with an explicit iteration count — strength depends on that count.";
  } else if (/^\{SSHA\}/.test(value)) {
    matches.push({
      algorithm: "SSHA (LDAP)",
      confidence: 90,
      note: "Salted SHA-1, base64 payload after the {SSHA} tag.",
    });
    explanation = "Common in LDAP directories (userPassword attribute).";
  } else if (/^\$9\$/.test(value) || /^\$4\$/.test(value)) {
    matches.push({
      algorithm: "Juniper JUNOS / Cisco type-9",
      confidence: 70,
      note: "Vendor-specific reversible/obfuscated scheme prefix.",
    });
    explanation = "Matches a vendor-specific network-device credential prefix.";
  } else if (/^ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) {
    matches.push({
      algorithm: "JSON Web Token (JWT)",
      confidence: 97,
      note: "Base64url header.payload.signature structure — not a password hash.",
    });
    explanation = "This looks like a JWT, not a password hash. Decode the header/payload to inspect claims.";
  } else if (isHex) {
    switch (length) {
      case 32:
        matches.push({ algorithm: "MD5", confidence: 80, note: "128-bit hex digest." });
        matches.push({
          algorithm: "NTLM",
          confidence: 70,
          note: "Same length — common in Windows dumps.",
        });
        matches.push({ algorithm: "MD4", confidence: 35, note: "Also 128-bit." });
        explanation =
          "32 hex characters = 128 bits. MD5 and NTLM are indistinguishable by length alone; context decides.";
        break;
      case 40:
        matches.push({ algorithm: "SHA-1", confidence: 85, note: "160-bit hex digest." });
        matches.push({ algorithm: "RIPEMD-160", confidence: 30, note: "Also 160-bit." });
        explanation = "40 hex characters = 160 bits, overwhelmingly SHA-1 in practice.";
        break;
      case 56:
        matches.push({ algorithm: "SHA-224", confidence: 80, note: "224-bit hex digest." });
        explanation = "56 hex characters = 224 bits (SHA-224 / SHA3-224).";
        break;
      case 64:
        matches.push({ algorithm: "SHA-256", confidence: 88, note: "256-bit hex digest." });
        matches.push({ algorithm: "SHA3-256", confidence: 35, note: "Same output size." });
        matches.push({ algorithm: "BLAKE2s", confidence: 20, note: "Also 256-bit." });
        explanation = "64 hex characters = 256 bits — the most common modern digest size.";
        break;
      case 96:
        matches.push({ algorithm: "SHA-384", confidence: 85, note: "384-bit hex digest." });
        explanation = "96 hex characters = 384 bits.";
        break;
      case 128:
        matches.push({ algorithm: "SHA-512", confidence: 88, note: "512-bit hex digest." });
        matches.push({ algorithm: "Whirlpool", confidence: 30, note: "Also 512-bit." });
        explanation = "128 hex characters = 512 bits.";
        break;
      case 16:
        matches.push({ algorithm: "MySQL 3.x / CRC-64", confidence: 45, note: "64-bit value." });
        explanation = "Very short digest — legacy or non-cryptographic checksum.";
        break;
      default:
        explanation = `Hexadecimal string of ${length} characters does not match a standard digest length.`;
    }
  } else if (isBase64) {
    matches.push({
      algorithm: "Base64-encoded digest",
      confidence: 55,
      note: "Decode first to measure the raw digest size.",
    });
    explanation =
      "Looks base64-encoded. Decode it, then match the byte length (16 = MD5, 20 = SHA-1, 32 = SHA-256).";
  } else {
    explanation = "Unrecognised format — mixed characters that match no common hash or crypt scheme.";
  }

  return {
    input: value,
    length,
    charset: isHex ? "Hexadecimal [0-9a-f]" : isBase64 ? "Base64-ish [A-Za-z0-9+/=]" : "Mixed / structured",
    matches,
    explanation,
  };
}
