export const openApiDocument = {
  openapi: "3.0.3",
  info: {
    title: "CypherGuard API",
    version: "1.0.0",
    description:
      "Production-grade backend API for CypherGuard: Password Strength Analyzer, Cracker & Resilience Auditor, Hash Identifier, Generators, Executive Posture Dashboard, and Settings.",
  },
  servers: [{ url: "/api/v1" }],
  components: {
    securitySchemes: {
      bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" },
    },
  },
  security: [{ bearerAuth: [] }],
  paths: {
    "/auth/register": {
      post: {
        summary: "Register a new user account",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["email", "password"],
                properties: {
                  email: { type: "string", format: "email", example: "analyst@cypherguard.sec" },
                  password: { type: "string", minLength: 8, example: "CypherGuard2026!Sec" },
                  displayName: { type: "string", example: "Lead Security Analyst" },
                },
              },
            },
          },
        },
        responses: { "201": { description: "Account created, tokens returned" } },
      },
    },
    "/auth/login": {
      post: {
        summary: "Authenticate user and receive JWT tokens",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["email", "password"],
                properties: {
                  email: { type: "string", format: "email", example: "analyst@cypherguard.sec" },
                  password: { type: "string", example: "CypherGuard2026!Sec" },
                },
              },
            },
          },
        },
        responses: { "200": { description: "Tokens returned" } },
      },
    },
    "/auth/refresh": {
      post: {
        summary: "Rotate refresh token for a new access token",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["refreshToken"],
                properties: {
                  refreshToken: { type: "string", example: "PASTE_REFRESH_TOKEN_HERE" },
                },
              },
            },
          },
        },
        responses: { "200": { description: "New token pair" } },
      },
    },
    "/auth/logout": {
      post: {
        summary: "Revoke a refresh token and sign out",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["refreshToken"],
                properties: {
                  refreshToken: { type: "string", example: "PASTE_REFRESH_TOKEN_HERE" },
                },
              },
            },
          },
        },
        responses: { "204": { description: "Logged out" } },
      },
    },
    "/auth/me": {
      get: { summary: "Get current authenticated user profile", responses: { "200": { description: "User profile" } } },
    },
    "/analyzer/analyze": {
      post: {
        summary: "Analyze password strength, entropy & HaveIBeenPwned breach exposure",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["password"],
                properties: {
                  password: { type: "string", example: "password123" },
                  saveToHistory: { type: "boolean", example: false },
                },
              },
            },
          },
        },
        responses: { "200": { description: "Analysis result with score, entropy, crack time, checks, breach info" } },
      },
    },
    "/cracker/crack": {
      post: {
        summary: "Simulate password hash cracking attack (Dictionary, Rules, Brute-Force)",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["target"],
                properties: {
                  target: {
                    type: "string",
                    description: "Raw hash string or plain secret to audit",
                    example: "5f4dcc3b5aa765d61d8327deb882cf99",
                  },
                  targetType: {
                    type: "string",
                    enum: ["hash", "plain"],
                    default: "hash",
                    example: "hash",
                  },
                  algorithm: {
                    type: "string",
                    enum: ["md5", "sha1", "sha256", "sha512", "ntlm"],
                    default: "md5",
                    example: "md5",
                  },
                  attackType: {
                    type: "string",
                    enum: ["dictionary", "rules", "brute-force"],
                    default: "dictionary",
                    example: "dictionary",
                  },
                  maxAttempts: {
                    type: "integer",
                    default: 100000,
                    example: 100000,
                  },
                },
              },
            },
          },
        },
        responses: { "200": { description: "Cracking results with plaintext, duration, and hash rate" } },
      },
    },
    "/cracker/wordlists": {
      get: {
        summary: "Get wordlists and mutation rules metadata",
        security: [],
        responses: { "200": { description: "Wordlist metadata" } },
      },
    },
    "/hash-identifier/identify": {
      post: {
        summary: "Identify cryptographic algorithm from raw hash digest",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["value"],
                properties: {
                  value: {
                    type: "string",
                    description: "Raw hash to identify (MD5, SHA, bcrypt, NTLM, Argon2, etc.)",
                    example: "31d6cfe0d16ae931b73c59d7e0c089c0",
                  },
                },
              },
            },
          },
        },
        responses: { "200": { description: "Likely algorithm matches with confidence percentages" } },
      },
    },
    "/generator/policies": {
      get: { summary: "List organizational password-policy presets (NIST, PCI-DSS, Corporate)", security: [], responses: { "200": { description: "Policy list" } } },
    },
    "/generator/log": {
      post: {
        summary: "Log password generation options (never the secret itself)",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["length"],
                properties: {
                  length: { type: "integer", example: 20 },
                  uppercase: { type: "boolean", example: true },
                  lowercase: { type: "boolean", example: true },
                  numbers: { type: "boolean", example: true },
                  symbols: { type: "boolean", example: true },
                  excludeSimilar: { type: "boolean", example: false },
                  excludeAmbiguous: { type: "boolean", example: false },
                },
              },
            },
          },
        },
        responses: { "204": { description: "Logged" } },
      },
    },
    "/passphrase/wordlist": {
      get: { summary: "Get diceware wordlist for client-side passphrase generation", security: [], responses: { "200": { description: "Wordlist" } } },
    },
    "/passphrase/log": {
      post: {
        summary: "Log passphrase generation options",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["words"],
                properties: {
                  words: { type: "integer", example: 5 },
                  numbers: { type: "boolean", example: true },
                  symbols: { type: "boolean", example: false },
                  separator: { type: "string", enum: ["-", " ", "_"], example: "-" },
                  capitalize: { type: "boolean", example: true },
                },
              },
            },
          },
        },
        responses: { "204": { description: "Logged" } },
      },
    },
    "/dashboard/summary": {
      get: { summary: "Aggregated password posture stats (total, avg score, distribution)", responses: { "200": { description: "Summary" } } },
    },
    "/dashboard/activity": {
      get: {
        summary: "Recent audit and generation activity feed",
        parameters: [
          {
            name: "limit",
            in: "query",
            schema: { type: "integer", default: 20, example: 10 },
            description: "Number of activity entries to retrieve",
          },
        ],
        responses: { "200": { description: "Activity list" } },
      },
    },
    "/dashboard/recommendations": {
      get: { summary: "Server-computed credential risk mitigation recommendations", responses: { "200": { description: "Recommendations" } } },
    },
    "/settings": {
      get: { summary: "Get current user's appearance & UI preferences", responses: { "200": { description: "Settings" } } },
      put: {
        summary: "Update user appearance & UI preferences",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  accent: { type: "string", example: "cyan" },
                  animSpeed: { type: "number", example: 1.0 },
                  fontSize: { type: "integer", example: 16 },
                  compact: { type: "boolean", example: false },
                },
              },
            },
          },
        },
        responses: { "200": { description: "Updated settings" } },
      },
    },
    "/settings/export": {
      post: {
        summary: "Export security analysis & generation history as CSV or JSON file",
        parameters: [
          {
            name: "format",
            in: "query",
            required: false,
            schema: { type: "string", enum: ["csv", "json"], default: "csv", example: "csv" },
            description: "Export format",
          },
        ],
        responses: { "200": { description: "Exported audit report" } },
      },
    },
    "/settings/history": {
      delete: { summary: "Clear all saved analysis scan history", responses: { "204": { description: "Cleared" } } },
    },
    "/tips": {
      get: { summary: "List educational defensive security tips and guidance", security: [], responses: { "200": { description: "Tips list" } } },
    },
  },
};
