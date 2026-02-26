import {
  createHash,
  randomBytes,
  createCipheriv,
  createDecipheriv
} from "crypto";

/**
 * Derive 32-byte key from secret
 */
function getKey(secret: string): Buffer {
  return createHash("sha256").update(secret).digest();
}

export function encryptNode(text: string, secret: string): string {
  const iv = randomBytes(12);
  const key = getKey(secret);

  const cipher = createCipheriv("aes-256-gcm", key, iv);

  let encrypted = cipher.update(text, "utf8", "base64");
  encrypted += cipher.final("base64");

  const tag = cipher.getAuthTag();

  return [
    iv.toString("base64"),
    tag.toString("base64"),
    encrypted
  ].join(".");
}

export function decryptNode(data: string, secret: string): string {
  const [ivB64, tagB64, encrypted] = data.split(".");

  if (!ivB64 || !tagB64 || !encrypted) {
    throw new Error("Invalid encrypted data");
  }

  const iv = Buffer.from(ivB64, "base64");
  const tag = Buffer.from(tagB64, "base64");
  const key = getKey(secret);

  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);

  let decrypted = decipher.update(encrypted, "base64", "utf8");
  decrypted += decipher.final("utf8");

  return decrypted;
}