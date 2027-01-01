import { createPublicKey } from "node:crypto";
import { one } from "./db.js";
export async function publicController(req, res) {
  let { spki } = await one(
    "select v->>'public' spki from config where k='pair'",
  );
  let key = createPublicKey({
    key: Buffer.from(spki, "base64"),
    format: "der",
    type: "spki",
  });
  if (key.asymmetricKeyType !== "ed25519") throw Error();
  res
    .type("text/plain")
    .send(key.export({ type: "spki", format: "der" }).toString("base64"));
}
