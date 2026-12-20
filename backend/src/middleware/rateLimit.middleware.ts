import rateLimit from "express-rate-limit";

/**
 * Simple in-memory rate limiters (per-process). For multi-instance
 * deployments, swap the `store` for `rate-limit-redis` pointed at
 * env.REDIS_URL — see README for the one-line change.
 */

export const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20, // 20 auth attempts / 15 min / IP
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many auth attempts, please try again later." },
});

export const analyzerLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: (req) => (req.user ? 60 : 20), // 60/min authenticated, 20/min anonymous
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many analysis requests, slow down." },
});

export const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 120,
  standardHeaders: true,
  legacyHeaders: false,
});
