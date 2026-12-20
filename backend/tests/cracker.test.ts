import { describe, expect, it } from "vitest";
import request from "supertest";
import { createApp } from "../src/app";

const app = createApp();

describe("Password Cracker API", () => {
  it("should return wordlists info", async () => {
    const res = await request(app).get("/api/v1/cracker/wordlists");
    expect(res.status).toBe(200);
    expect(res.body.dictionarySize).toBeGreaterThan(10);
    expect(res.body.supportedAlgorithms).toContain("MD5");
  });

  it("should crack an MD5 hash of 'password'", async () => {
    // MD5 of "password" is 5f4dcc3b5aa765d61d8327deb882cf99
    const res = await request(app)
      .post("/api/v1/cracker/crack")
      .send({
        target: "5f4dcc3b5aa765d61d8327deb882cf99",
        algorithm: "md5",
        attackType: "dictionary",
      });

    expect(res.status).toBe(200);
    expect(res.body.cracked).toBe(true);
    expect(res.body.plaintext).toBe("password");
    expect(res.body.hashRate).toBeGreaterThan(0);
  });

  it("should crack a rule-based mutated SHA-256 hash of 'admin123!'", async () => {
    // SHA-256 of "admin123!"
    const crypto = await import("crypto");
    const targetHash = crypto.createHash("sha256").update("admin123!").digest("hex");

    const res = await request(app)
      .post("/api/v1/cracker/crack")
      .send({
        target: targetHash,
        algorithm: "sha256",
        attackType: "rules",
      });

    expect(res.status).toBe(200);
    expect(res.body.cracked).toBe(true);
    expect(res.body.plaintext).toBe("admin123!");
  });
});
