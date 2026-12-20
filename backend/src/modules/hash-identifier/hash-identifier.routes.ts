import { Router } from "express";
import { z } from "zod";
import { validate } from "../../middleware/validate.middleware";
import { generalLimiter } from "../../middleware/rateLimit.middleware";
import { identifyHash } from "../../lib/password-engine";

export const hashIdentifierRouter = Router();

const identifySchema = z.object({
  value: z.string().min(1).max(2048),
});

// Stateless, no persistence, no logging of `value` — see errorHandler /
// logger redaction lists which also cover this field defensively.
hashIdentifierRouter.post("/identify", generalLimiter, validate(identifySchema), (req, res) => {
  const result = identifyHash(req.body.value);
  if (!result) {
    return res.status(400).json({ error: "Empty input" });
  }
  res.json(result);
});
