import argon2 from "argon2";
import crypto from "node:crypto";
import { v4 as uuid } from "uuid";
import { prisma } from "../../lib/prisma";
import { env } from "../../lib/env";
import { signAccessToken, signRefreshToken, verifyRefreshToken } from "../../lib/jwt";
import { ApiError } from "../../middleware/errorHandler";
import { analyzePassword } from "../../lib/password-engine";
import type { LoginInput, RegisterInput } from "./auth.schema";

function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function publicUser(user: { id: string; email: string; displayName: string | null; createdAt: Date }) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    createdAt: user.createdAt,
  };
}

async function issueTokenPair(userId: string, email: string) {
  const jti = uuid();
  const accessToken = signAccessToken({ sub: userId, email });
  const refreshToken = signRefreshToken({ sub: userId, jti });

  const expiresAt = new Date(Date.now() + env.JWT_REFRESH_EXPIRES_IN_DAYS * 24 * 60 * 60 * 1000);
  await prisma.refreshToken.create({
    data: {
      id: jti,
      userId,
      tokenHash: hashToken(refreshToken),
      expiresAt,
    },
  });

  return { accessToken, refreshToken };
}

export async function register(input: RegisterInput) {
  const existing = await prisma.user.findUnique({ where: { email: input.email } });
  if (existing) {
    throw new ApiError(409, "An account with this email already exists");
  }

  // Reject account creation for passwords that score too low —
  // enforce basic strength server-side too, not just in the UI.
  const analysis = analyzePassword(input.password);
  if (analysis.score < 30 || analysis.isCommon) {
    throw new ApiError(
      400,
      "Password is too weak. Please choose something longer and less predictable.",
    );
  }

  const passwordHash = await argon2.hash(input.password, { type: argon2.argon2id });

  const user = await prisma.user.create({
    data: {
      email: input.email,
      passwordHash,
      displayName: input.displayName,
      settings: { create: {} },
    },
  });

  const tokens = await issueTokenPair(user.id, user.email);
  return { user: publicUser(user), ...tokens };
}

export async function login(input: LoginInput) {
  const user = await prisma.user.findUnique({ where: { email: input.email } });
  if (!user) throw new ApiError(401, "Invalid email or password");

  const valid = await argon2.verify(user.passwordHash, input.password);
  if (!valid) throw new ApiError(401, "Invalid email or password");

  const tokens = await issueTokenPair(user.id, user.email);
  return { user: publicUser(user), ...tokens };
}

export async function refresh(refreshToken: string) {
  let payload;
  try {
    payload = verifyRefreshToken(refreshToken);
  } catch {
    throw new ApiError(401, "Invalid or expired refresh token");
  }

  const record = await prisma.refreshToken.findUnique({ where: { id: payload.jti } });
  if (!record || record.revoked || record.expiresAt < new Date()) {
    throw new ApiError(401, "Refresh token is no longer valid");
  }
  if (record.tokenHash !== hashToken(refreshToken)) {
    throw new ApiError(401, "Refresh token mismatch");
  }

  // Rotate: revoke the old one, issue a new pair.
  await prisma.refreshToken.update({ where: { id: record.id }, data: { revoked: true } });

  const user = await prisma.user.findUniqueOrThrow({ where: { id: record.userId } });
  const tokens = await issueTokenPair(user.id, user.email);
  return { user: publicUser(user), ...tokens };
}

export async function logout(refreshToken: string) {
  try {
    const payload = verifyRefreshToken(refreshToken);
    await prisma.refreshToken.updateMany({
      where: { id: payload.jti },
      data: { revoked: true },
    });
  } catch {
    // token already invalid/expired — logout is idempotent either way
  }
}

export async function getMe(userId: string) {
  const user = await prisma.user.findUniqueOrThrow({ where: { id: userId } });
  return publicUser(user);
}
