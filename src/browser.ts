/**
 * Convert string → ArrayBuffer
 */
function strToArrayBuffer(str: string): ArrayBuffer {
  return new TextEncoder().encode(str).buffer;
}

/**
 * Uint8Array → Base64
 */
function uint8ToBase64(arr: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

/**
 * Base64 → Uint8Array
 */
function base64ToUint8(b64: string): Uint8Array {
  const binary = atob(b64);
  const arr = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    arr[i] = binary.charCodeAt(i);
  }

  return arr;
}

/**
 * Derive AES key from password
 */
async function getKey(secret: string): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    strToArrayBuffer(secret),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: strToArrayBuffer("securewave"),
      iterations: 100000,
      hash: "SHA-256"
    },
    baseKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypt (Browser)
 */
export async function encryptBrowser(
  text: string,
  secret: string
): Promise<string> {

  // Create IV using pure ArrayBuffer (TS-safe)
  const ivBuffer = new ArrayBuffer(12);
  const iv = new Uint8Array(ivBuffer);

  crypto.getRandomValues(iv);

  const key = await getKey(secret);

  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: ivBuffer as ArrayBuffer
    },
    key,
    strToArrayBuffer(text)
  );

  return [
    uint8ToBase64(iv),
    uint8ToBase64(new Uint8Array(encrypted))
  ].join(".");
}

/**
 * Decrypt (Browser)
 */
export async function decryptBrowser(
  data: string,
  secret: string
): Promise<string> {

  const [ivB64, encB64] = data.split(".");

  if (!ivB64 || !encB64) {
    throw new Error("Invalid encrypted format");
  }

  const iv = base64ToUint8(ivB64);
  const encrypted = base64ToUint8(encB64);

  const key = await getKey(secret);

  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: iv.buffer as ArrayBuffer
    },
    key,
    encrypted.buffer as ArrayBuffer
  );

  return new TextDecoder().decode(decrypted);
}