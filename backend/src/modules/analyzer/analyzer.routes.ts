import { Router } from "express";
import { optionalAuth } from "../../middleware/auth.middleware";
import { validate } from "../../middleware/validate.middleware";
import { analyzerLimiter } from "../../middleware/rateLimit.middleware";
import { analyzeSchema } from "./analyzer.schema";
import { analyzePassword } from "../../lib/password-engine";
import { checkPasswordBreach } from "../../lib/hibp";
import { env } from "../../lib/env";
import { prisma } from "../../lib/prisma";

export const analyzerRouter = Router();

analyzerRouter.post(
  "/analyze",
  optionalAuth,
  analyzerLimiter,
  validate(analyzeSchema),
  async (req, res, next) => {
    try {
      const { password, saveToHistory } = req.body as { password: string; saveToHistory: boolean };

      const analysis = analyzePassword(password);
      const breach = env.HIBP_ENABLED
        ? await checkPasswordBreach(password)
        : { pwned: false, count: 0 };

      // `password` goes out of scope after this point — never persisted,
      // logged, or included in the response body.

      if (saveToHistory && req.user) {
        await prisma.analysisRecord.create({
          data: {
            userId: req.user.id,
            score: analysis.score,
            level: analysis.level,
            entropy: analysis.entropy,
            lengthChars: password.length,
            hasUpper: analysis.composition.uppercase > 0,
            hasLower: analysis.composition.lowercase > 0,
            hasNumbers: analysis.composition.numbers > 0,
            hasSymbols: analysis.composition.symbols > 0,
            isCommon: analysis.isCommon,
            dictHitCount: analysis.dictHitCount,
            wasBreached: breach.pwned,
            breachCount: breach.count,
          },
        });
      }

      res.json({
        score: analysis.score,
        level: analysis.level,
        entropy: analysis.entropy,
        crackTime: analysis.crackTime,
        checks: analysis.checks,
        recommendations: analysis.recommendations,
        composition: analysis.composition,
        breach,
      });
    } catch (err) {
      next(err);
    }
  },
);
