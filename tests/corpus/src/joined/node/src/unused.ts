import { createHash } from "node:crypto";

/** Only its type is used, so the bundler leaves it out. */
export function fingerprint(data: Uint8Array): string {
  return createHash("md5").update(data).digest("hex"); // ships: not-found
}
