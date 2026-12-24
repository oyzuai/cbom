import { createCipheriv, createHmac, randomBytes, scryptSync, type CipherGCMTypes } from "node:crypto";

const enum Size {
  Key = 32,
  Nonce = 12,
}

export class Session {
  private readonly key: Buffer;
  private readonly cipher: CipherGCMTypes = "aes-256-gcm";

  constructor(secret: string) {
    this.key = scryptSync(secret, "salt", Size.Key); // ships: yes
  }

  issue(id: string): string {
    const nonce = randomBytes(Size.Nonce);
    const cipher = createCipheriv(this.cipher, this.key, nonce); // ships: yes
    const body = Buffer.concat([cipher.update(id, "utf8"), cipher.final()]);
    return `${body.toString("base64url")}.${this.sign(body)}`;
  }

  private sign(body: Buffer): string {
    return createHmac("sha512", this.key).update(body).digest("base64url"); // ships: yes
  }
}
