import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { dkimVerify } from "mailauth";
import { simpleParser } from "mailparser";

process.env.ORIGIN ||= "https://controller.example.org";
const { compose } = await import("../queue.js");

const token = "a".repeat(48);
const url = new URL(process.env.ORIGIN).origin + "/report#" + token;
const contact = "abuse@bounce.example.org";
const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
const dkim = {
  domainName: "example.org",
  keySelector: "mt",
  privateKey: privateKey.export({ format: "pem", type: "pkcs8" }),
};
const html = '<body><p>Hi <a href="https://example.org/a">a</a></p></body>';
const bodies = {
  "HTML-only": { html },
  "text-only": { text: "Hi" },
  multipart: { html, text: "Hi" },
};

for (const [kind, content] of Object.entries(bodies))
  for (const link of [undefined, true, false])
    test(`${kind} with the report link ${link ?? "unset"}`, async () => {
      const { raw } = await compose(
        { body: { from: "n@example.org", to: "u@example.net", ...content } },
        dkim,
        { token, contact, link },
      );
      const source = Buffer.from(raw, "base64");
      const message = await simpleParser(source, {
        skipHtmlToText: true,
        skipTextToHtml: true,
      });
      for (const part of ["html", "text"]) {
        if (!content[part]) assert.ok(!message[part]);
        else if (link === false)
          assert.equal(message[part].trim(), content[part]);
        else assert.ok(message[part].includes(url));
      }
      assert.equal(message.headers.get("x-report-abuse"), url);
      assert.equal(message.headers.get("x-abuse-contact"), contact);
      assert.equal(message.headers.get("cfbl-address"), contact + "; report=arf");
      assert.equal(message.headers.get("cfbl-feedback-id"), token);
      const { results } = await dkimVerify(source, {
        resolver: async () => [
          [
            "v=DKIM1; k=rsa; p=" +
              publicKey
                .export({ format: "der", type: "spki" })
                .toString("base64"),
          ],
        ],
      });
      assert.equal(results[0].status.result, "pass");
      const signed = results[0].signingHeaders.keys.toLowerCase();
      for (const name of ["x-report-abuse", "x-abuse-contact", "cfbl-address"])
        assert.ok(signed.includes(name));
    });

test("open and click tracking is the same in both states", async () => {
  const tracked = (link) =>
    compose(
      {
        id: "d1",
        body: { from: "n@example.org", to: "u@example.net", html, tracking: true },
      },
      dkim,
      { token, link },
    );
  for (const link of [true, false]) {
    const { raw, links } = await tracked(link);
    const message = await simpleParser(Buffer.from(raw, "base64"));
    assert.deepEqual(links, ["https://example.org/a"]);
    assert.ok(message.html.includes("/c/d1/0") && message.html.includes("/o/d1"));
    assert.equal(message.html.includes(url), link);
  }
});
