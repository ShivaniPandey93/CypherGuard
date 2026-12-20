import express from "express";
import cors from "cors";
import helmet from "helmet";
import compression from "compression";
import pinoHttp from "pino-http";
import swaggerUi from "swagger-ui-express";

import { env } from "./lib/env";
import { logger } from "./lib/logger";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler";
import { generalLimiter } from "./middleware/rateLimit.middleware";
import { openApiDocument } from "./openapi";

import { authRouter } from "./modules/auth/auth.routes";
import { analyzerRouter } from "./modules/analyzer/analyzer.routes";
import { generatorRouter } from "./modules/generator/generator.routes";
import { passphraseRouter } from "./modules/passphrase/passphrase.routes";
import { hashIdentifierRouter } from "./modules/hash-identifier/hash-identifier.routes";
import { dashboardRouter } from "./modules/dashboard/dashboard.routes";
import { settingsRouter } from "./modules/settings/settings.routes";
import { tipsRouter } from "./modules/tips/tips.routes";
import { crackerRouter } from "./modules/cracker/cracker.routes";

export function createApp() {
  const app = express();

  app.disable("x-powered-by");
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
        },
      },
    }),
  );
  app.use(
    cors({
      origin: env.CORS_ORIGIN.split(",").map((s) => s.trim()),
      credentials: true,
    }),
  );
  app.use(compression());
  app.use(express.json({ limit: "64kb" })); // small limit — no endpoint needs large bodies
  app.use(
    pinoHttp({
      logger,
      redact: ["req.headers.authorization"],
    }),
  );
  app.use(generalLimiter);

  app.get("/health", (_req, res) => res.json({ status: "ok", time: new Date().toISOString() }));

  // Root route: redirect to interactive API documentation
  app.get("/", (_req, res) => res.redirect("/api/docs"));

  app.use("/api/docs", swaggerUi.serve, swaggerUi.setup(openApiDocument));

  const api = express.Router();
  api.use("/auth", authRouter);
  api.use("/analyzer", analyzerRouter);
  api.use("/generator", generatorRouter);
  api.use("/passphrase", passphraseRouter);
  api.use("/hash-identifier", hashIdentifierRouter);
  api.use("/dashboard", dashboardRouter);
  api.use("/settings", settingsRouter);
  api.use("/tips", tipsRouter);
  api.use("/cracker", crackerRouter);

  app.use("/api/v1", api);

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
