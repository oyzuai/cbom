// The cryptography that browsers have, in TypeScript.
interface Sealed {
  iv: Uint8Array;
  data: ArrayBuffer;
}

const SIGNING: EcKeyImportParams = { name: "ECDSA", namedCurve: "P-384" };
const { subtle } = globalThis.crypto;

export class Box {
  private readonly length: number = 256;

  constructor(private readonly name: string = "AES-GCM") {}

  async seal(text: string): Promise<Sealed> {
    const key = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: this.length },
      false,
      ["encrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new TextEncoder().encode(`${this.name}: ${text}`);
    return { iv, data: await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data) };
  }
}

export const digest = (data: BufferSource) => subtle.digest("SHA-1", data);

export async function sign(raw: BufferSource, data: BufferSource) {
  const key = await subtle.importKey("pkcs8", raw, SIGNING, false, ["sign"]);
  return subtle.sign({ name: "ECDSA", hash: { name: "SHA-512" } }, key, data);
}

export async function derive(password: BufferSource, salt: BufferSource) {
  const key = await subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
  return subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 600000 }, key, 256);
}
