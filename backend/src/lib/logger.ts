import pino from "pino";
import { env } from "./env";

/**
 * Structured logger that automatically redacts any field that could
 * ever contain a raw secret (password, passphrase, hash value being
 * identified, tokens). This is a defense-in-depth measure — routes
 * must still avoid passing secrets into log calls in the first place.
 */
export const logger = pino({
  level: env.NODE_ENV === "production" ? "info" : "debug",
  redact: {
    paths: [
      "req.body.password",
      "req.body.newPassword",
      "req.body.passphrase",
      "req.body.value",
      "req.headers.authorization",
      "*.password",
      "*.passwordHash",
      "*.accessToken",
      "*.refreshToken",
    ],
    censor: "[REDACTED]",
  },
});
