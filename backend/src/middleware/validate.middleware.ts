import type { NextFunction, Request, Response } from "express";
import type { ZodSchema } from "zod";

type Part = "body" | "query" | "params";

export function validate(schema: ZodSchema, part: Part = "body") {
  return (req: Request, res: Response, next: NextFunction) => {
    const result = schema.safeParse(req[part]);
    if (!result.success) {
      return res.status(400).json({
        error: "Validation failed",
        details: result.error.flatten(),
      });
    }
    // Replace with the parsed (and stripped-of-unknown-keys) data.
    (req as any)[part] = result.data;
    next();
  };
}
