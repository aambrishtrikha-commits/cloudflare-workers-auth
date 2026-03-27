# Cloudflare Workers Auth

Drop-in authentication for Cloudflare Workers — JWT access/refresh tokens, PBKDF2 password hashing, role-based authorization, and rate limiting. Works with Supabase, D1, or any database.

## Why This Exists

Cloudflare Workers have runtime constraints that break common auth libraries:

| Library | Problem on Workers |
|---------|-------------------|
| **bcrypt** | Exceeds 10ms CPU limit — throws `Worker exceeded CPU time limit` |
| **jsonwebtoken** | Depends on Node.js `crypto` module — not available in Workers |
| **passport.js** | Express dependency — doesn't run on Workers |
| **argon2** | Requires native bindings — not available in Workers |

This library uses **PBKDF2** (Web Crypto API) and **jose** (Web Crypto API) — both natively supported in Cloudflare Workers with zero external dependencies beyond jose.

## Install

```bash
npm install cloudflare-workers-auth
```

Or copy the source files directly into your Worker project.

## Quick Start

```typescript
import { hashPassword, verifyPassword, signAccessToken, signRefreshToken, verifyToken, authenticate, authorize } from 'cloudflare-workers-auth';

// Hash a password (PBKDF2, 100k iterations, SHA-256)
const hash = await hashPassword('user-password');

// Verify a password (constant-time comparison)
const valid = await verifyPassword('user-password', hash);

// Sign tokens
const access = await signAccessToken({ userId: 'abc', role: 'ADMIN' }, env.JWT_SECRET);
const refresh = await signRefreshToken({ userId: 'abc', role: 'ADMIN' }, env.JWT_SECRET);

// Verify token
const payload = await verifyToken(access, env.JWT_SECRET);
```

### With Hono.js

```typescript
import { Hono } from 'hono';
import { authenticate, authorize, requireRank } from 'cloudflare-workers-auth/middleware';

const app = new Hono();

// Protect routes
app.use('/api/*', authenticate());
app.use('/api/admin/*', authorize('ADMIN', 'SUPERADMIN'));
app.use('/api/settings/*', requireRank('MANAGER'));
```

## API Reference

### Password Hashing

```typescript
hashPassword(password: string): Promise<string>
```
Returns `salt:hash` hex string. Uses PBKDF2 with 100,000 iterations, SHA-256, 32-byte random salt.

```typescript
verifyPassword(password: string, stored: string): Promise<boolean>
```
Constant-time comparison using bitwise XOR — prevents timing attacks.

### JWT

```typescript
signAccessToken(payload: object, secret: string, expiry?: string): Promise<string>
```
Default expiry: 15 minutes. Algorithm: HS256 via jose.

```typescript
signRefreshToken(payload: object, secret: string, expiry?: string): Promise<string>
```
Default expiry: 7 days.

```typescript
verifyToken(token: string, secret: string): Promise<TokenPayload>
```
Throws on invalid/expired token.

```typescript
hashRefreshToken(token: string): Promise<string>
```
SHA-256 hash for storing refresh tokens in database (never store raw tokens).

### Middleware (Hono.js)

```typescript
authenticate()      // Verify JWT from Authorization: Bearer header
authorize(...roles) // Require specific role(s)
requireRank(role)   // Require minimum role level
rateLimit(config)   // Rate limiting per IP
```

### Role Hierarchy

Default rank order (customizable):

```
VIEWER (1) < AGENT (2) < MANAGER (3) < ADMIN (4) < SUPERADMIN (5)
```

`requireRank('MANAGER')` allows MANAGER, ADMIN, and SUPERADMIN.

## Auth Flow

```
Login
  → PBKDF2 verify password
  → Issue access token (15min) + refresh token (7d)
  → Store SHA-256 hash of refresh token in DB
  → Return both tokens to client

API Request
  → Authorization: Bearer <access_token>
  → authenticate() middleware verifies
  → authorize() checks role

Token Refresh
  → POST /auth/refresh { refreshToken }
  → Verify refresh token
  → Compare SHA-256 hash with DB
  → Rotate: issue new access + refresh, update DB hash

Logout
  → NULL refresh_token_hash in DB
  → Client discards tokens
```

## Security Design Decisions

| Decision | Why |
|----------|-----|
| PBKDF2 over bcrypt | bcrypt exceeds Workers CPU limit |
| jose over jsonwebtoken | jsonwebtoken needs Node.js crypto |
| 100k PBKDF2 iterations | OWASP minimum recommendation |
| Constant-time comparison | Prevents timing attacks on password verification |
| Refresh token hashing | Raw tokens never stored — compromised DB doesn't leak sessions |
| Token rotation | Every refresh issues new tokens — limits stolen token window |
| Short access token (15min) | Limits exposure window if token is intercepted |

## Examples

See `examples/` for complete working examples:
- `examples/hono-supabase.ts` — Full auth routes with Supabase
- `examples/hono-d1.ts` — Full auth routes with Cloudflare D1

## Topics

`cloudflare-workers` `authentication` `jwt` `pbkdf2` `hono` `supabase` `authorization` `rbac` `rate-limiting` `edge-computing`

## License

MIT

## Author

Built by [Ankit Ambrish Trikha](https://github.com/aambrishtrikha-commits)
