import { Router } from "express";
import { z } from "zod";
import { optionalAuth } from "../../middleware/auth.middleware";
import { validate } from "../../middleware/validate.middleware";
import { generalLimiter } from "../../middleware/rateLimit.middleware";
import { prisma } from "../../lib/prisma";

export const generatorRouter = Router();

const POLICIES = [
  {
    id: "nist-800-63b",
    name: "NIST 800-63B",
    minLength: 8,
    recommendedLength: 16,
    requireUppercase: false,
    requireLowercase: false,
    requireNumbers: false,
    requireSymbols: false,
    notes: "Favors length over complexity rules; checks against known-breached lists instead.",
  },
  {
    id: "pci-dss",
    name: "PCI-DSS v4.0",
    minLength: 12,
    recommendedLength: 16,
    requireUppercase: true,
    requireLowercase: true,
    requireNumbers: true,
    requireSymbols: true,
    notes: "Minimum 12 characters with numeric and alphabetic characters (v4.0).",
  },
  {
    id: "corporate-default",
    name: "Corporate Default",
    minLength: 14,
    recommendedLength: 20,
    requireUppercase: true,
    requireLowercase: true,
    requireNumbers: true,
    requireSymbols: true,
    notes: "A stricter general-purpose baseline for internal accounts.",
  },
];

generatorRouter.get("/policies", generalLimiter, (_req, res) => {
  res.json({ policies: POLICIES });
});

const logSchema = z.object({
  length: z.number().int().min(1).max(256),
  uppercase: z.boolean(),
  lowercase: z.boolean(),
  numbers: z.boolean(),
  symbols: z.boolean(),
  excludeSimilar: z.boolean(),
  excludeAmbiguous: z.boolean(),
});

// Records only the *options* used to generate a password — the
// generated password itself is created client-side and never sent here.
generatorRouter.post(
  "/log",
  optionalAuth,
  generalLimiter,
  validate(logSchema),
  async (req, res, next) => {
    try {
      if (req.user) {
        await prisma.generationEvent.create({
          data: {
            userId: req.user.id,
            type: "password",
            length: req.body.length,
            optionsJson: JSON.stringify(req.body),
          },
        });
      }
      res.status(204).send();
    } catch (err) {
      next(err);
    }
  },
);
