import { PrismaClient } from "@prisma/client";

declare global {
  // eslint-disable-next-line no-var
  var __prisma: PrismaClient | undefined;
}

function createClient(): PrismaClient {
  try {
    return (
      global.__prisma ??
      new PrismaClient({
        log: process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"],
      })
    );
  } catch (err) {
    // In environments where `prisma generate` hasn't been run yet (e.g. a
    // fresh checkout before `npm run prisma:generate`), defer the crash
    // until a DB call is actually attempted instead of crashing on import
    // — this keeps DB-independent routes/tests usable.
    // eslint-disable-next-line no-console
    console.error(
      "[prisma] client failed to initialize — did you run `npx prisma generate --schema=src/prisma/schema.prisma`?",
      err,
    );
    return new Proxy(
      {},
      {
        get() {
          throw new Error(
            "Prisma client is not generated. Run `npx prisma generate --schema=src/prisma/schema.prisma`.",
          );
        },
      },
    ) as PrismaClient;
  }
}

export const prisma = createClient();

if (process.env.NODE_ENV !== "production") {
  global.__prisma = prisma;
}
