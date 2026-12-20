import { Router } from "express";
import { generalLimiter } from "../../middleware/rateLimit.middleware";
import tips from "../../data/tips.json";

export const tipsRouter = Router();

// Static JSON today; swap for a DB-backed model later if a content
// team needs to edit tips without a redeploy.
tipsRouter.get("/", generalLimiter, (_req, res) => {
  res.json({ tips });
});
