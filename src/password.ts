/**
 * PBKDF2 password hashing for Cloudflare Workers.
 * Uses Web Crypto API — no external dependencies.
 */
const ITERATIONS = 100_000;
const HASH_ALGO = "SHA-256";
const SALT_BYTES = 32;
const KEY_BITS = 256;

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const hash = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: ITERATIONS, hash: HASH_ALGO }, keyMaterial, KEY_BITS);
  return toHex(salt) + ":" + toHex(new Uint8Array(hash));
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [saltHex, storedHashHex] = stored.split(":");
  if (!saltHex || !storedHashHex) return false;
  const salt = fromHex(saltHex);
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const hash = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: ITERATIONS, hash: HASH_ALGO }, keyMaterial, KEY_BITS);
  const computedHex = toHex(new Uint8Array(hash));
  if (computedHex.length !== storedHashHex.length) return false;
  let diff = 0;
  for (let i = 0; i < computedHex.length; i++) diff |= computedHex.charCodeAt(i) ^ storedHashHex.charCodeAt(i);
  return diff === 0;
}

function toHex(bytes: Uint8Array): string { return [...bytes].map(b => b.toString(16).padStart(2, "0")).join(""); }
function fromHex(hex: string): Uint8Array { return new Uint8Array(hex.match(/.{2}/g)!.map(b => parseInt(b, 16))); }
