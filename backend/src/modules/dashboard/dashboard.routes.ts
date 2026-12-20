import { Router } from "express";
import { z } from "zod";
import { requireAuth } from "../../middleware/auth.middleware";
import { validate } from "../../middleware/validate.middleware";
import { prisma } from "../../lib/prisma";

export const dashboardRouter = Router();

dashboardRouter.get("/summary", requireAuth, async (req, res, next) => {
  try {
    const userId = req.user!.id;
    const [total, breachedCount, avgAgg, levelCounts] = await Promise.all([
      prisma.analysisRecord.count({ where: { userId } }),
      prisma.analysisRecord.count({ where: { userId, wasBreached: true } }),
      prisma.analysisRecord.aggregate({ where: { userId }, _avg: { score: true } }),
      prisma.analysisRecord.groupBy({ by: ["level"], where: { userId }, _count: { level: true } }),
    ]);

    const scoreDistribution = {
      veryWeak: 0,
      weak: 0,
      moderate: 0,
      strong: 0,
      veryStrong: 0,
    };
    const map: Record<string, keyof typeof scoreDistribution> = {
      "Very Weak": "veryWeak",
      Weak: "weak",
      Moderate: "moderate",
      Strong: "strong",
      "Very Strong": "veryStrong",
    };
    for (const row of levelCounts) {
      const key = map[row.level];
      if (key) scoreDistribution[key] = row._count.level;
    }

    res.json({
      totalAnalyses: total,
      breachedCount,
      avgScore: Math.round(avgAgg._avg.score ?? 0),
      scoreDistribution,
    });
  } catch (err) {
    next(err);
  }
});

const activityQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
});

dashboardRouter.get(
  "/activity",
  requireAuth,
  validate(activityQuerySchema, "query"),
  async (req, res, next) => {
    try {
      const userId = req.user!.id;
      const limit = (req.query as any).limit as number;

      const [analyses, generations] = await Promise.all([
        prisma.analysisRecord.findMany({
          where: { userId },
          orderBy: { createdAt: "desc" },
          take: limit,
        }),
        prisma.generationEvent.findMany({
          where: { userId },
          orderBy: { createdAt: "desc" },
          take: limit,
        }),
      ]);

      const activity = [
        ...analyses.map((a: (typeof analyses)[number]) => ({
          type: "analysis" as const,
          text: `Analyzed a ${a.lengthChars}-character password — score ${a.score}${a.wasBreached ? " (found in breach list)" : ""}`,
          createdAt: a.createdAt,
        })),
        ...generations.map((g: (typeof generations)[number]) => ({
          type: "generation" as const,
          text:
            g.type === "passphrase"
              ? `Generated a ${g.wordCount}-word passphrase`
              : `Generated a ${g.length}-character password`,
          createdAt: g.createdAt,
        })),
      ]
        .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
        .slice(0, limit);

      res.json({ activity });
    } catch (err) {
      next(err);
    }
  },
);

dashboardRouter.get("/recommendations", requireAuth, async (req, res, next) => {
  try {
    const userId = req.user!.id;
    const [shortCount, dictCount, breachedCount, noSymbolCount, total] = await Promise.all([
      prisma.analysisRecord.count({ where: { userId, lengthChars: { lt: 12 } } }),
      prisma.analysisRecord.count({ where: { userId, dictHitCount: { gt: 0 } } }),
      prisma.analysisRecord.count({ where: { userId, wasBreached: true } }),
      prisma.analysisRecord.count({ where: { userId, hasSymbols: false } }),
      prisma.analysisRecord.count({ where: { userId } }),
    ]);

    const recommendations: { text: string; tone: "danger" | "warning" | "info" }[] = [];
    if (breachedCount > 0) {
      recommendations.push({
        text: `${breachedCount} analyzed password(s) were found in known breach lists — rotate them now.`,
        tone: "danger",
      });
    }
    if (shortCount > 0) {
      recommendations.push({
        text: `${shortCount} analyzed password(s) were shorter than 12 characters.`,
        tone: "warning",
      });
    }
    if (dictCount > 0) {
      recommendations.push({
        text: `${dictCount} analyzed password(s) contained dictionary words.`,
        tone: "warning",
      });
    }
    if (noSymbolCount > 0) {
      recommendations.push({
        text: `${noSymbolCount} analyzed password(s) had no symbols.`,
        tone: "info",
      });
    }
    if (total > 0 && recommendations.length === 0) {
      recommendations.push({ text: "Your analyzed passwords look solid. Keep it up!", tone: "info" });
    }

    res.json({ recommendations });
  } catch (err) {
    next(err);
  }
});
