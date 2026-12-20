import { Router } from "express";
import crypto from "crypto";
import { z } from "zod";
import { validate } from "../../middleware/validate.middleware";
import { generalLimiter } from "../../middleware/rateLimit.middleware";

export const crackerRouter = Router();

const COMMON_DICTIONARY = [
  "password", "123456", "123456789", "qwerty", "12345678", "111111", "1234567890",
  "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon", "football",
  "abc123", "password1", "qwerty123", "sunshine", "princess", "login", "secret",
  "shadow", "master", "hello", "server", "system", "hunter", "orange", "purple",
  "silver", "coffee", "guitar", "rocket", "tiger", "eagle", "ninja", "school",
  "college", "cyber", "security", "student", "india", "football", "baseball",
  "computer", "internet", "flower", "garden", "family", "charlie", "donald",
  "superman", "batman", "trustno1", "solaris", "starlight", "matrix", "hacker"
];

function computeHash(plain: string, algo: string): string {
  const normalizedAlgo = algo.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (normalizedAlgo === "md5") {
    return crypto.createHash("md5").update(plain).digest("hex");
  }
  if (normalizedAlgo === "sha1") {
    return crypto.createHash("sha1").update(plain).digest("hex");
  }
  if (normalizedAlgo === "sha256") {
    return crypto.createHash("sha256").update(plain).digest("hex");
  }
  if (normalizedAlgo === "sha512") {
    return crypto.createHash("sha512").update(plain).digest("hex");
  }
  if (normalizedAlgo === "ntlm") {
    // NTLM is MD4 of UTF-16LE password
    const buffer = Buffer.from(plain, "utf16le");
    return crypto.createHash("md4").update(buffer).digest("hex");
  }
  return crypto.createHash("sha256").update(plain).digest("hex");
}

function applyLeetspeak(word: string): string[] {
  const map: Record<string, string> = {
    a: "@", e: "3", i: "1", o: "0", s: "$", t: "7"
  };
  let sub = word;
  for (const [k, v] of Object.entries(map)) {
    sub = sub.replaceAll(k, v);
  }
  return [sub];
}

function generateMutations(word: string): string[] {
  const set = new Set<string>();
  set.add(word);
  set.add(word.toLowerCase());
  set.add(word.toUpperCase());
  set.add(word.charAt(0).toUpperCase() + word.slice(1));

  const suffixes = ["1", "123", "2024", "2025", "2026", "!", "@", "#", "123!", "!@#"];
  for (const base of Array.from(set)) {
    for (const suf of suffixes) {
      set.add(base + suf);
    }
  }

  const leet = applyLeetspeak(word.toLowerCase());
  for (const l of leet) {
    set.add(l);
    for (const suf of suffixes) {
      set.add(l + suf);
    }
  }

  return Array.from(set);
}

const crackSchema = z.object({
  target: z.string().min(1).max(2048),
  targetType: z.enum(["hash", "plain"]).default("hash"),
  algorithm: z.enum(["md5", "sha1", "sha256", "sha512", "ntlm"]).default("sha256"),
  attackType: z.enum(["dictionary", "rules", "brute-force"]).default("rules"),
  maxAttempts: z.number().int().min(100).max(500000).default(100000),
});

crackerRouter.post("/crack", generalLimiter, validate(crackSchema), (req, res) => {
  const { target, targetType, algorithm, attackType, maxAttempts } = req.body;
  const startTime = Date.now();

  let targetHash = target.trim().toLowerCase();
  if (targetType === "plain") {
    targetHash = computeHash(target.trim(), algorithm).toLowerCase();
  }

  let attempts = 0;
  let cracked = false;
  let plaintext = "";
  let methodUsed = "";
  const candidatesTested: string[] = [];

  // Phase 1: Dictionary Attack
  if (!cracked) {
    for (const word of COMMON_DICTIONARY) {
      attempts++;
      const hash = computeHash(word, algorithm).toLowerCase();
      if (attempts <= 20) candidatesTested.push(word);
      if (hash === targetHash) {
        cracked = true;
        plaintext = word;
        methodUsed = "Direct Dictionary Match";
        break;
      }
      if (attempts >= maxAttempts) break;
    }
  }

  // Phase 2: Rule-Based Mutations
  if (!cracked && (attackType === "rules" || attackType === "brute-force")) {
    for (const word of COMMON_DICTIONARY) {
      if (attempts >= maxAttempts) break;
      const mutations = generateMutations(word);
      for (const mut of mutations) {
        attempts++;
        const hash = computeHash(mut, algorithm).toLowerCase();
        if (attempts <= 20) candidatesTested.push(mut);
        if (hash === targetHash) {
          cracked = true;
          plaintext = mut;
          methodUsed = "Rule-Based Dictionary Mutation";
          break;
        }
        if (attempts >= maxAttempts) break;
      }
      if (cracked) break;
    }
  }

  // Phase 3: Fast Numeric / Alphanumeric Brute Force (short combinations)
  if (!cracked && attackType === "brute-force" && attempts < maxAttempts) {
    const chars = "abcdefghijklmnopqrstuvwxyz0123456789!@#$";
    const maxLen = 4;

    function search(current: string): boolean {
      if (attempts >= maxAttempts) return false;
      attempts++;
      const hash = computeHash(current, algorithm).toLowerCase();
      if (attempts <= 20) candidatesTested.push(current);
      if (hash === targetHash) {
        cracked = true;
        plaintext = current;
        methodUsed = "Brute Force Pattern Search";
        return true;
      }

      if (current.length < maxLen) {
        for (let i = 0; i < chars.length; i++) {
          if (search(current + chars[i])) return true;
        }
      }
      return false;
    }

    for (let i = 0; i < chars.length; i++) {
      if (search(chars[i])) break;
    }
  }

  const durationMs = Math.max(1, Date.now() - startTime);
  const hashRate = Math.round((attempts / durationMs) * 1000);

  res.json({
    cracked,
    plaintext: cracked ? plaintext : null,
    targetHash,
    algorithm: algorithm.toUpperCase(),
    attempts,
    durationMs,
    hashRate,
    methodUsed: cracked ? methodUsed : "Exhausted Attack Parameters",
    sampleCandidates: candidatesTested.slice(0, 15),
  });
});

crackerRouter.get("/wordlists", generalLimiter, (_req, res) => {
  res.json({
    dictionarySize: COMMON_DICTIONARY.length,
    mutationRulesCount: 24,
    supportedAlgorithms: ["MD5", "SHA1", "SHA256", "SHA512", "NTLM"],
    sampleWords: COMMON_DICTIONARY.slice(0, 10),
  });
});
