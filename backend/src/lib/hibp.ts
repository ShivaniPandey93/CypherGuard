import crypto from "node:crypto";

export interface BreachResult {
  pwned: boolean;
  count: number;
}

/**
 * Checks a password against the HaveIBeenPwned Pwned Passwords API
 * using the k-anonymity model:
 *  1. SHA-1 hash the password locally.
 *  2. Send only the first 5 hex characters of the hash.
 *  3. HIBP returns every suffix that shares that prefix, with counts.
 *  4. Match the remaining 35 characters locally.
 *
 * The full password and full hash NEVER leave this process.
 * `password` is used only in-memory here and must never be logged.
 */
export async function checkPasswordBreach(password: string): Promise<BreachResult> {
  const sha1 = crypto.createHash("sha1").update(password, "utf8").digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);

    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: {
        "Add-Padding": "true",
        "User-Agent": "CypherGuard-Backend",
      },
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (!res.ok) {
      // Fail open (treat as "unknown, not flagged") rather than block the
      // whole analyze request if the third-party API is unreachable.
      return { pwned: false, count: 0 };
    }

    const body = await res.text();
    const lines = body.split("\n");
    for (const line of lines) {
      const [lineSuffix, countStr] = line.trim().split(":");
      if (lineSuffix === suffix) {
        const count = Number.parseInt(countStr ?? "0", 10);
        return { pwned: count > 0, count: Number.isNaN(count) ? 0 : count };
      }
    }
    return { pwned: false, count: 0 };
  } catch {
    // Network failure / timeout — fail open, never block the analyzer.
    return { pwned: false, count: 0 };
  }
}
