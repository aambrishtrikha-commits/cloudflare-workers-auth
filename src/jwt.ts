import { SignJWT, jwtVerify, type JWTPayload } from "jose";

export interface TokenPayload extends JWTPayload {
  userId: string;
  role: string;
  type: "access" | "refresh";
}

function getSecret(s: string): Uint8Array { return new TextEncoder().encode(s); }

export async function signAccessToken(payload: { userId: string; role: string }, secret: string, expiry = "15m"): Promise<string> {
  return new SignJWT({ ...payload, type: "access" as const }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().setExpirationTime(expiry).sign(getSecret(secret));
}

export async function signRefreshToken(payload: { userId: string; role: string }, secret: string, expiry = "7d"): Promise<string> {
  return new SignJWT({ ...payload, type: "refresh" as const }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().setExpirationTime(expiry).sign(getSecret(secret));
}

export async function verifyToken(token: string, secret: string): Promise<TokenPayload> {
  const { payload } = await jwtVerify(token, getSecret(secret));
  return payload as TokenPayload;
}

export async function hashRefreshToken(token: string): Promise<string> {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return [...new Uint8Array(hash)].map(b => b.toString(16).padStart(2, "0")).join("");
}
