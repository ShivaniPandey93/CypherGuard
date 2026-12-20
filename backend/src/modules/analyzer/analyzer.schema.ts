import { z } from "zod";

export const analyzeSchema = z.object({
  password: z.string().min(1).max(512),
  saveToHistory: z.boolean().optional().default(false),
});

export type AnalyzeInput = z.infer<typeof analyzeSchema>;
