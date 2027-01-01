import { generateKeyPairSync } from "node:crypto";
import { dkimSign } from "mailauth";
const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
export async function signed(source, signingDomain = "example.org") {
  const { signatures } = await dkimSign(source, {
    signatureData: [
      {
        signingDomain,
        selector: "test",
        privateKey: keys.privateKey.export({ format: "pem", type: "pkcs8" }),
      },
    ],
  });
  return Buffer.from(signatures + source);
}
export async function lookup() {
  return [
    "v=DKIM1; k=rsa; p=" +
      keys.publicKey.export({ format: "der", type: "spki" }).toString("base64"),
  ];
}
