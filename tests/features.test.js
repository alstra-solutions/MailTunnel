import { test } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { generateKeyPairSync } from "node:crypto";
import { simpleParser } from "mailparser";
process.env.ORIGIN ||= "https://controller.example.org";
const { zones } = await import("../health.js");
const { sample, verified } = await import("../tester.js");
const { compose } = await import("../queue.js");
const { publicReports, review, reviewSQL, abuseMail } =
  await import("../complaints.js");
const { init, random, one, q, pool, add, hash, origin } =
  await import("../db.js");
test("delegation discovery, MX owner and relative DKIM", async () => {
  const records = await zones(
    [
      "bounce.example.org",
      "mt._domainkey.example.org",
      "smtp.delegated.example.org",
    ].map((name) => ({ name })),
    async (name) =>
      ["example.org", "delegated.example.org"].includes(name) ? [{}] : [],
  );
  assert.deepEqual(
    records.map((r) => r.relative),
    ["bounce", "mt._domainkey", "smtp"],
  );
  assert.equal(records[2].zone, "delegated.example.org");
});
test("tester uses a fresh destination and plain paragraphs", () => {
  const a = sample("alice@example.org"),
    b = sample("alice@example.org");
  assert.match(a.id, /^[a-f0-9]{12}$/);
  assert.equal(a.message.to[0].address, a.id + "@maileroo-tester.com");
  assert.ok(a.message.plain.split("\n\n").length >= 6);
  assert.notEqual(a.message.plain, b.message.plain);
  assert.notEqual(a.id, b.id);
  assert.equal(a.message.html, undefined);
});
test("report footer avoids tracking, CFBL and unsubscribe fields are signed", async () => {
  const token = random(24);
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const { raw, links } = await compose(
    {
      body: {
        from: "alice@example.org",
        to: "user@example.net",
        text: "Hello",
        html: "<body>Hello</body>",
        tracking: true,
        headers: { "List-Unsubscribe": "<https://example.org/leave>" },
      },
    },
    {
      domainName: "example.org",
      keySelector: "mt",
      privateKey: privateKey.export({ format: "pem", type: "pkcs8" }),
    },
    { token, contact: "abuse@bounce.example.org" },
  );
  const m = await simpleParser(Buffer.from(raw, "base64"));
  assert.ok(
    m.text.includes("/report#" + token) && m.html.includes("/report#" + token),
  );
  assert.equal(links.length, 0);
  assert.equal(m.headers.get("cfbl-feedback-id"), token);
  const sig = m.headerLines.find((h) => h.key === "dkim-signature").line;
  for (const name of [
    "cfbl-address",
    "cfbl-feedback-id",
    "x-report-abuse",
    "list-unsubscribe",
  ])
    assert.ok(sig.toLowerCase().includes(name));
});
test(
  "confirmed POST, ARF dedupe and atomic review",
  { skip: !process.env.TEST_REPORTS },
  async (t) => {
    const url = new URL(process.env.DATABASE_URL);
    assert.equal(url.hostname, "127.0.0.1");
    assert.equal(url.pathname, "/reportfixture");
    await init();
    t.after(() => pool.end());
    assert.equal((await q("select 1 from messages")).length, 0);
    await add("Domains", "example.org", { public: "fixture" });
    await add("Identities", "alice@example.org", {});
    assert.deepEqual(await verified(async () => []), []);
    assert.deepEqual(
      await verified(async () => ["v=DKIM1; k=rsa; p=fixture"]),
      ["alice@example.org"],
    );
    const token = random(24);
    await q(
      "insert into messages(ref,sender) values('fixture','alice@example.org')",
    );
    await q(
      "insert into deliveries(id,ref,recipient,state,complaint_hash) values('d','fixture','user@example.net','accepted',$1)",
      [hash(token)],
    );
    const app = express();
    publicReports(app);
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    t.after(() => server.close());
    const base = "http://127.0.0.1:" + server.address().port + "/report";
    const post = (body, from = origin) =>
      fetch(base, {
        method: "POST",
        headers: { origin: from, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    assert.equal((await fetch(base)).status, 200);
    assert.equal((await post({ token })).status, 400);
    assert.equal(
      (await post({ token, confirm: true }, "https://other.example.org"))
        .status,
      400,
    );
    assert.equal(
      (await post({ token: random(24), confirm: true })).status,
      204,
    );
    assert.equal((await q(reviewSQL)).length, 0);
    for (let i = 0; i < 2; i++)
      assert.equal((await post({ token, confirm: true })).status, 204);
    const arf = (category, id = token) =>
      Buffer.from(
        [
          "From: user@example.net",
          "Content-Type: multipart/report; report-type=feedback-report; boundary=x",
          "",
          "--x",
          "Content-Type: text/plain",
          "",
          "Report",
          "--x",
          "Content-Type: message/feedback-report",
          "",
          "Feedback-Type: " + category,
          "Version: 1",
          "User-Agent: fixture",
          "",
          "--x",
          "Content-Type: text/rfc822-headers",
          "",
          "CFBL-Feedback-ID: " + id,
          "",
          "--x--",
          "",
        ].join("\r\n"),
      ).toString("base64");
    const receive = (raw) => abuseMail(raw, "bounce.example.org");
    assert.equal(await receive(arf("invalid")), 422);
    for (const category of ["abuse", "abuse", "not-spam"])
      assert.equal(await receive(arf(category)), 204);
    assert.equal(await receive(arf("fraud", random(24))), 204);
    const rows = await q(reviewSQL);
    assert.equal(rows.length, 4);
    assert.equal(rows.filter((x) => x.ref).length, 3);
    for (const row of rows.filter((x) => !x.ref || x.category === "not-spam"))
      await assert.rejects(review({ id: row.id, action: "suppress" }));
    assert.equal((await q("select * from suppressed")).length, 0);
    const good = {
      id: rows.find((x) => x.channel === "web").id,
      action: "suppress",
    };
    await review(good);
    await assert.rejects(review(good));
    assert.equal(
      (await one("select * from suppressed")).email,
      "user@example.net",
    );
  },
);
