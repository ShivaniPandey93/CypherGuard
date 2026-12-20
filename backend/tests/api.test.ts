import { describe, expect, it } from "vitest";
import request from "supertest";
import { createApp } from "../src/app";

const app = createApp();

describe("health check", () => {
  it("GET /health returns ok", async () => {
    const res = await request(app).get("/health");
    expect(res.status).toBe(200);
    expect(res.body.status).toBe("ok");
  });
});

describe("authentication flow", () => {
  const testUser = {
    email: `test_${Date.now()}@cypherguard.sec`,
    password: "StrongSecretPassphrase2026!",
    displayName: "Security Tester",
  };

  it("registers a new user successfully", async () => {
    const res = await request(app)
      .post("/api/v1/auth/register")
      .send(testUser);
    expect(res.status).toBe(201);
    expect(res.body.user.email).toBe(testUser.email);
    expect(res.body.accessToken).toBeDefined();
    expect(res.body.refreshToken).toBeDefined();
  });

  it("logs in with created user successfully", async () => {
    const res = await request(app)
      .post("/api/v1/auth/login")
      .send({ email: testUser.email, password: testUser.password });
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe(testUser.email);
    expect(res.body.accessToken).toBeDefined();
  });
});

describe("validation", () => {
  it("rejects register with invalid email", async () => {
    const res = await request(app)
      .post("/api/v1/auth/register")
      .send({ email: "not-an-email", password: "somethingLong123!" });
    expect(res.status).toBe(400);
  });

  it("rejects analyze with empty password", async () => {
    const res = await request(app).post("/api/v1/analyzer/analyze").send({ password: "" });
    expect(res.status).toBe(400);
  });

  it("rejects hash-identifier with missing value", async () => {
    const res = await request(app).post("/api/v1/hash-identifier/identify").send({});
    expect(res.status).toBe(400);
  });
});

describe("public read-only endpoints", () => {
  it("GET /api/v1/tips returns a list", async () => {
    const res = await request(app).get("/api/v1/tips");
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.tips)).toBe(true);
  });

  it("GET /api/v1/passphrase/wordlist returns words", async () => {
    const res = await request(app).get("/api/v1/passphrase/wordlist");
    expect(res.status).toBe(200);
    expect(res.body.count).toBeGreaterThan(0);
  });

  it("GET /api/v1/generator/policies returns presets", async () => {
    const res = await request(app).get("/api/v1/generator/policies");
    expect(res.status).toBe(200);
    expect(res.body.policies.length).toBeGreaterThan(0);
  });
});
