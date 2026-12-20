import { describe, expect, it } from "vitest";
import { analyzePassword, identifyHash, levelFromScore } from "../src/lib/password-engine";

describe("analyzePassword", () => {
  it("scores a common password very low", () => {
    const result = analyzePassword("password");
    expect(result.isCommon).toBe(true);
    expect(result.score).toBeLessThanOrEqual(12);
    expect(result.level).toBe("Very Weak");
  });

  it("scores a long random password highly", () => {
    const result = analyzePassword("Xk9$mQ2#vL8@nR5!wZ3&pC7*");
    expect(result.score).toBeGreaterThan(80);
    expect(result.isCommon).toBe(false);
  });

  it("detects sequential patterns", () => {
    const result = analyzePassword("abcdefg12345");
    const seqCheck = result.checks.find((c) => c.id === "sequential");
    expect(seqCheck?.status).toBe("warning");
  });

  it("computes composition counts correctly", () => {
    const result = analyzePassword("Ab1!Ab1!");
    expect(result.composition.uppercase).toBe(2);
    expect(result.composition.lowercase).toBe(2);
    expect(result.composition.numbers).toBe(2);
    expect(result.composition.symbols).toBe(2);
  });
});

describe("levelFromScore", () => {
  it("maps score ranges to levels", () => {
    expect(levelFromScore(0)).toBe("Very Weak");
    expect(levelFromScore(25)).toBe("Weak");
    expect(levelFromScore(50)).toBe("Moderate");
    expect(levelFromScore(70)).toBe("Strong");
    expect(levelFromScore(95)).toBe("Very Strong");
  });
});

describe("identifyHash", () => {
  it("identifies bcrypt", () => {
    const result = identifyHash("$2b$12$KIXWQJz5j5KIXWQJz5j5KIXWQJz5j5KIXWQJz5j5KIXWQJz5j5KIX");
    expect(result?.matches[0]?.algorithm).toBe("bcrypt");
  });

  it("identifies a 64-char hex digest as SHA-256", () => {
    const hex = "a".repeat(64);
    const result = identifyHash(hex);
    expect(result?.matches.some((m) => m.algorithm === "SHA-256")).toBe(true);
  });

  it("returns null for empty input", () => {
    expect(identifyHash("   ")).toBeNull();
  });

  it("identifies a JWT structure", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    const result = identifyHash(jwt);
    expect(result?.matches[0]?.algorithm).toBe("JSON Web Token (JWT)");
  });
});
