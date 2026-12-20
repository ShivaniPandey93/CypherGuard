import { Router } from "express";
import { z } from "zod";
import { optionalAuth } from "../../middleware/auth.middleware";
import { validate } from "../../middleware/validate.middleware";
import { generalLimiter } from "../../middleware/rateLimit.middleware";
import { prisma } from "../../lib/prisma";
import wordlist from "../../data/wordlist.json";

export const passphraseRouter = Router();

/**
 * Serves the diceware-style wordlist so the client can generate
 * passphrases entirely in-browser (the passphrase itself is never
 * sent to the server). Swap `src/data/wordlist.json` for the full
 * EFF long wordlist (7776 words, https://www.eff.org/dice) in
 * production for maximum per-word entropy (~12.9 bits/word).
 */
passphraseRouter.get("/wordlist", generalLimiter, (_req, res) => {
  res.json({ words: wordlist, count: wordlist.length, bitsPerWord: +Math.log2(wordlist.length).toFixed(2) });
});

const logSchema = z.object({
  words: z.number().int().min(2).max(20),
  numbers: z.boolean(),
  symbols: z.boolean(),
  separator: z.enum(["-", " ", "_"]),
  capitalize: z.boolean(),
});

// Records only the *options* used — never the generated passphrase itself.
passphraseRouter.post(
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
            type: "passphrase",
            wordCount: req.body.words,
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
