import type { Context, Next } from "hono";
import { verifyToken, type TokenPayload } from "./jwt";

declare module "hono" { interface ContextVariableMap { user: TokenPayload; } }

const DEFAULT_RANKS: Record<string, number> = { VIEWER: 1, AGENT: 2, MANAGER: 3, ADMIN: 4, SUPERADMIN: 5 };

export function authenticate() {
  return async (c: Context, next: Next) => {
    const h = c.req.header("Authorization");
    if (!h?.startsWith("Bearer ")) return c.json({ success: false, message: "Missing authorization" }, 401);
    try {
      const p = await verifyToken(h.slice(7), c.env.JWT_SECRET);
      if (p.type !== "access") return c.json({ success: false, message: "Invalid token type" }, 401);
      c.set("user", p);
      await next();
    } catch { return c.json({ success: false, message: "Invalid or expired token" }, 401); }
  };
}

export function authorize(...roles: string[]) {
  return async (c: Context, next: Next) => {
    const u = c.get("user");
    if (!u || !roles.includes(u.role)) return c.json({ success: false, message: "Insufficient permissions" }, 403);
    await next();
  };
}

export function requireRank(minRole: string, ranks = DEFAULT_RANKS) {
  return async (c: Context, next: Next) => {
    const u = c.get("user");
    if ((ranks[u?.role] ?? 0) < (ranks[minRole] ?? 999)) return c.json({ success: false, message: "Insufficient role level" }, 403);
    await next();
  };
}
