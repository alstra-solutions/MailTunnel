import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { domainToUnicode } from "node:url";
import tls from "node:tls";
import { createInterface } from "node:readline";
process.env.ORIGIN ||= "http://localhost";
const { blocked, parseList, update } = await import("../disposable.js");
const text = readFileSync(
  new URL("../disposable/domains.txt", import.meta.url),
  "utf8",
);
const entries = parseList(text);
const first = [...entries][0],
  idn = [...entries].find((x) => x.includes(".xn--"));
test("offline snapshot matches exact domains, label boundaries and IDNA", () => {
  for (const domain of [
    first,
    "A.B." + first.toUpperCase() + ".",
    idn,
    domainToUnicode(idn),
  ])
    assert.ok(blocked("a@" + domain));
  assert.ok(!blocked("a@not" + first));
  assert.ok(!blocked("a@" + first + ".example.org"));
  assert.ok(!blocked("a@example.org"));
});
test("bad refresh keeps previous entries and success time", async () => {
  const prior = { refreshed: "previous" };
  for (const response of [
    new Response("", { status: 503 }),
    new Response(""),
    new Response(text.slice(0, 200000)),
    new Response(text + "bad domain\n"),
    new Response(text + first + "\n"),
    new Response("a".repeat(2097153)),
    null,
  ]) {
    const result = await update(entries, prior, async () => {
      if (!response) throw Error("Timeout");
      return response;
    });
    assert.equal(result.entries, entries);
    assert.equal(result.info.status, "Failed");
    assert.equal(result.info.refreshed, "previous");
  }
  const next = await update(entries, prior, async (url, options) => {
    assert.ok(url.startsWith("https://"));
    assert.ok(options.signal);
    assert.equal(options.redirect, "error");
    return new Response(text + "added.example.org\n");
  });
  assert.ok(blocked("a@added.example.org", next.entries));
  assert.equal(next.info.status, "Updated");
});
test(
  "API rejection, authenticated partial SMTP RCPT and no queue or suppression writes",
  { skip: !process.env.TEST_DISPOSABLE },
  async (t) => {
    const { one, add, pool, random, hash } = await import("../db.js");
    t.after(() => pool.end());
    const db = new URL(process.env.DATABASE_URL);
    assert.equal(db.hostname, "127.0.0.1");
    assert.equal(db.pathname, "/disposabletest");
    assert.equal(new URL(process.env.ORIGIN).hostname, "127.0.0.1");
    assert.equal(await one("select 1 from resources"), undefined);
    const key = random(),
      sender = "alice@example.org";
    await add("Domains", "example.org", {});
    await add("Identities", sender, {});
    for (const kind of ["API Keys", "SMTP"])
      await add(kind, "listmonk", { hash: hash(key) });
    for (const field of ["to", "cc", "bcc"]) {
      const address = "User@A." + first.toUpperCase() + ".";
      const res = await fetch(process.env.ORIGIN + "/api/v2/emails", {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": key },
        body: JSON.stringify({
          from: { address: sender },
          to: { address: "other@example.org" },
          [field]: { address },
          subject: "test",
          plain: "test",
        }),
      });
      assert.equal(res.status, 422);
      assert.deepEqual(await res.json(), {
        success: false,
        data: null,
        message: "Disposable email domain rejected: " + address,
      });
    }
    const socket = tls.connect({
      host: "127.0.0.1",
      port: Number(process.env.SMTP_PORT),
      servername: "second.example.org",
      ca: readFileSync(process.env.TEST_DISPOSABLE),
    });
    t.after(() => socket.destroy());
    const lines = createInterface({ input: socket })[Symbol.asyncIterator]();
    async function expect(command, pattern) {
      if (command) socket.write(command + "\r\n");
      let line;
      do {
        line = (await lines.next()).value;
      } while (/^\d{3}-/.test(line));
      assert.match(line, pattern);
    }
    await expect("", /^220/);
    await expect("EHLO localhost", /^250/);
    await expect(
      "AUTH PLAIN " + Buffer.from("\0listmonk\0" + key).toString("base64"),
      /^235/,
    );
    await expect("MAIL FROM:<" + sender + ">", /^250/);
    for (const domain of [first, "sub." + first + ".", idn])
      await expect(
        "RCPT TO:<blocked@" + domain + ">",
        /^550 5\.7\.1 Disposable email domain rejected:/,
      );
    await expect("RCPT TO:<other@example.org>", /^250/);
    await expect("RSET", /^250/);
    await expect("QUIT", /^221/);
    assert.equal(
      (await one("select count(*)::int n from disposable_rejections")).n,
      6,
    );
    for (const table of ["messages", "deliveries", "suppressed"])
      assert.equal(await one("select 1 from " + table), undefined);
  },
);
