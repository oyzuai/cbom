// The same program is in the tests as it is written and as it is shipped.
import { createServer } from "node:http";
import { label } from "planted-library";
import { Session } from "./session";
import { fingerprint } from "./unused";

const session = new Session(process.env.KEY ?? "");

createServer((request, response) => {
  const id: string = request.headers["x-id"] as string;
  response.setHeader("x-label", label(id));
  response.end(session.issue(id));
}).listen(8080);

export type Fingerprint = ReturnType<typeof fingerprint>;
