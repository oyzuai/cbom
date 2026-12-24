import { generateKeyPairSync } from "node:crypto";
import test from "node:test";

// It never ships.
test("a key", () => {
  generateKeyPairSync("rsa", { modulusLength: 2048 }); // ships: not-found
});
