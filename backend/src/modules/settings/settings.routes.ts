import { Router } from "express";
import { z } from "zod";
import { requireAuth } from "../../middleware/auth.middleware";
import { validate } from "../../middleware/validate.middleware";
import { prisma } from "../../lib/prisma";

export const settingsRouter = Router();

settingsRouter.get("/", requireAuth, async (req, res, next) => {
  try {
    const settings = await prisma.settings.upsert({
      where: { userId: req.user!.id },
      update: {},
      create: { userId: req.user!.id },
    });
    res.json(settings);
  } catch (err) {
    next(err);
  }
});

const updateSchema = z.object({
  accent: z.string().min(1).max(30).optional(),
  animSpeed: z.number().min(0.5).max(2).optional(),
  fontSize: z.number().int().min(14).max(20).optional(),
  compact: z.boolean().optional(),
});

settingsRouter.put("/", requireAuth, validate(updateSchema), async (req, res, next) => {
  try {
    const settings = await prisma.settings.upsert({
      where: { userId: req.user!.id },
      update: req.body,
      create: { userId: req.user!.id, ...req.body },
    });
    res.json(settings);
  } catch (err) {
    next(err);
  }
});

const exportQuerySchema = z.object({
  format: z.enum(["csv", "json"]).optional().default("json"),
});

settingsRouter.post(
  "/export",
  requireAuth,
  validate(exportQuerySchema, "query"),
  async (req, res, next) => {
    try {
      const userId = req.user!.id;
      const format = (req.query as any).format as "csv" | "json";

      const [analyses, generations] = await Promise.all([
        prisma.analysisRecord.findMany({ where: { userId }, orderBy: { createdAt: "desc" } }),
        prisma.generationEvent.findMany({ where: { userId }, orderBy: { createdAt: "desc" } }),
      ]);

      if (format === "json") {
        res.setHeader("Content-Disposition", "attachment; filename=cypherguard-history.json");
        res.setHeader("Content-Type", "application/json");
        return res.send(JSON.stringify({ analyses, generations }, null, 2));
      }

      // CSV export (analyses only — flat, easy to open in a spreadsheet)
      const header = [
        "id",
        "score",
        "level",
        "entropy",
        "lengthChars",
        "hasUpper",
        "hasLower",
        "hasNumbers",
        "hasSymbols",
        "isCommon",
        "dictHitCount",
        "wasBreached",
        "breachCount",
        "createdAt",
      ];
      const rows = analyses.map((a: (typeof analyses)[number]) =>
        [
          a.id,
          a.score,
          a.level,
          a.entropy,
          a.lengthChars,
          a.hasUpper,
          a.hasLower,
          a.hasNumbers,
          a.hasSymbols,
          a.isCommon,
          a.dictHitCount,
          a.wasBreached,
          a.breachCount,
          a.createdAt.toISOString(),
        ].join(","),
      );
      const csv = [header.join(","), ...rows].join("\n");

      res.setHeader("Content-Disposition", "attachment; filename=cypherguard-history.csv");
      res.setHeader("Content-Type", "text/csv");
      res.send(csv);
    } catch (err) {
      next(err);
    }
  },
);

settingsRouter.delete("/history", requireAuth, async (req, res, next) => {
  try {
    const userId = req.user!.id;
    await prisma.$transaction([
      prisma.analysisRecord.deleteMany({ where: { userId } }),
      prisma.generationEvent.deleteMany({ where: { userId } }),
    ]);
    res.status(204).send();
  } catch (err) {
    next(err);
  }
});
