import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import express from "express";
import nodemailer from "nodemailer";
process.env.ORIGIN ||= "https://controller.example.org";
const { config, bounceDomain, reports, returnPath, checkListener } =
  await import("../bounce.js");
const { bounceRecords } = await import("../health.js");
test("aligned by default, shared and legacy modes, parking and wildcard MX checks", async () => {
  assert.equal(bounceDomain("example.org", config({})), "bounce.example.org");
  assert.equal(config({ BOUNCE_MODE: "mailbox" }), null);
  assert.equal(
    bounceDomain(
      "example.org",
      config({ BOUNCE_MODE: "shared", BOUNCE_DOMAIN: "reports.example.net" }),
    ),
    "reports.example.net",
  );
  const targets = [{ name: "exit.example.org", detail: { ip: "8.8.8.8" } }];
  const parked = await bounceRecords(
    "bounce.example.org",
    targets,
    async (n, t) => (t === "CNAME" ? ["parking.example.org"] : []),
  );
  assert.match(parked[0].value, /Wildcard/);
  assert.ok(parked.every((r) => !r.ok));
  const good = await bounceRecords(
    "bounce.example.org",
    targets,
    async (n, t) =>
      t === "MX"
        ? [{ preference: 10, exchange: targets[0].name }]
        : t === "A"
          ? ["8.8.8.8"]
          : [],
  );
  assert.ok(good.every((r) => r.ok));
});
test(
  "signed HTTPS exit callback, STARTTLS DSN, duplicates, outage and DKIM-gated suppression",
  { skip: !process.env.TEST_BOUNCE_PEM },
  async (t) => {
    const { init, pool, q, one, get, random, add } = await import("../db.js");
    assert.equal(new URL(process.env.DATABASE_URL).pathname, "/bouncetest");
    await init();
    assert.ok(
      ["localhost", "127.0.0.1"].includes(
        new URL(process.env.DATABASE_URL).hostname,
      ),
    );
    assert.equal(
      (await one("select count(*)::int n from messages")).n,
      0,
      "Use a fresh disposable database",
    );
    assert.equal((await one("select count(*)::int n from resources")).n, 0);
    t.after(() => pool.end());
    const { gateway } = await import("../../MailTunnel-Exit/server.js");
    const { receiver, bridge } =
      await import("../../MailTunnel-Exit/bounce.js");
    const { dispatch } = await import("../queue.js");
    const pem = readFileSync(process.env.TEST_BOUNCE_PEM),
      tls = { cert: pem, key: pem },
      local = "127.0.0.1",
      host = "second.example.org";
    async function bind(s) {
      await new Promise((r) => s.listen(0, local, r));
      t.after(() => {
        s.close();
        s.closeAllConnections?.();
      });
      return (s.server || s).address().port;
    }
    const exit = gateway(host, (await get("pair")).public, () => {
      throw Error("Unexpected outbound send");
    });
    t.after(() => exit.emit("close"));
    const port = await bind(
      createServer(tls, (req, res) => exit.emit("request", req, res)),
    );
    await add("Exit Nodes", host, { verified: true, paused: true, ip: local });
    const app = express();
    let outage = false,
      calls = 0;
    reports(app, (node, job) => {
      assert.ok(job.confirmBounce);
      if (outage && ++calls === 2) throw Error();
      return dispatch({ ...node, port }, job);
    });
    const web = await bind(createServer(tls, app));
    const submit = bridge(host, "controller.example.org", async () => ({
      host: local,
      port: web,
    }));
    const smtp = await bind(receiver(host, pem, submit));
    const probe = await checkListener(
      { name: host, detail: { ip: local } },
      async () => ({ ready: true }),
      { port: smtp },
    );
    assert.deepEqual(probe, { signed: true, starttls: "verified" });
    assert.equal(
      (
        await checkListener(
          { name: "wrong.example.org", detail: { ip: local } },
          async () => ({ ready: true }),
          { port: smtp },
        )
      ).starttls === "verified",
      false,
    );
    let path = returnPath("example.org", config({})),
      id = random(),
      ref = random(12);
    await q(
      "insert into messages(ref,owner,sender,subject,body) values($1,'fixture','alice@example.org','test','{}')",
      [ref],
    );
    await q(
      "insert into deliveries(id,ref,recipient,state,bounce_hash) values($1,$2,'user@example.org','accepted',$3)",
      [id, ref, path.digest],
    );
    const report = [
      "From: postmaster@example.org",
      "To: " + path.address,
      "MIME-Version: 1.0",
      "Content-Type: multipart/report; report-type=delivery-status; boundary=sep",
      "",
      "--sep",
      "Content-Type: text/plain",
      "",
      "Failure",
      "--sep",
      "Content-Type: message/delivery-status",
      "",
      "Reporting-MTA: dns; mx.example.org",
      "",
      "Final-Recipient: rfc822; user@example.org",
      "Action: failed",
      "Status: 5.1.1",
      "",
      "--sep--",
      "",
    ].join("\r\n");
    function send(to = path.address, raw = report, from = "", plain = false) {
      return nodemailer
        .createTransport({
          host: local,
          port: smtp,
          ignoreTLS: plain,
          requireTLS: !plain,
          tls: { servername: host },
        })
        .sendMail({ envelope: { from, to }, raw });
    }
    const rejects = (promise, code) =>
      assert.rejects(promise, (e) => e.responseCode === code);
    await rejects(send("someone@example.org"), 550);
    await rejects(send(path.address.replace("bounce.", "other.")), 550);
    await rejects(send(path.address, report, "alice@example.org"), 550);
    await rejects(send(path.address, report, "", true), 530);
    await rejects(
      send(
        path.address,
        report.replace("user@example.org", "other@example.org"),
      ),
      554,
    );
    await add("Domains", "example.org", {});
    const contact = "abuse@bounce.example.org";
    const plainReport =
      "From: person@example.net\r\nSubject: abuse\r\n\r\nPlease investigate person@example.net";
    await rejects(
      send("abuse@bounce.invalid.org", plainReport, "person@example.net"),
      550,
    );
    for (let i = 0; i < 2; i++)
      assert.match(
        (await send(contact, plainReport, "person@example.net")).response,
        /^250/,
      );
    const complaints = await q("select * from complaints");
    assert.equal(complaints.length, 1);
    assert.equal(complaints[0].delivery, null);
    assert.ok(!complaints[0].note.includes("@"));
    outage = true;
    await rejects(send(), 451);
    assert.equal(calls, 2);
    assert.equal(
      (await one("select count(*)::int n from bounce_reports")).n,
      0,
    );
    outage = false;
    for (let i = 0; i < 2; i++) assert.match((await send()).response, /^250/);
    assert.equal(
      (await one("select count(*)::int n from bounce_reports")).n,
      1,
    );
    const row = await one("select state,events from deliveries where id=$1", [
      id,
    ]);
    assert.equal(row.state, "accepted");
    assert.equal(row.events.length, 1);
    assert.equal(row.events[0].status, "5.1.1");
    assert.equal((await one("select count(*)::int n from suppressed")).n, 0);
    const { signed, lookup } = await import("./report-fixture.js");
    const { receive } = await import("../bounce.js");
    const check = async (raw) =>
      receive(
        {
          exit: host,
          nonce: random(),
          address: path.address,
          source: raw.toString("base64"),
        },
        config({}),
        async () => ({ confirmed: true }),
        lookup,
      );
    await check(await signed(report, "foreign.example.org"));
    await check(
      await signed(report.replace(path.address, "other@example.org")),
    );
    const valid = await signed(report);
    await check(Buffer.from(valid.toString().replace("Failure", "Forged")));
    assert.equal((await one("select count(*)::int n from suppressed")).n, 0);
    await check(
      await signed(
        report
          .replace("Action: failed", "Action: delayed")
          .replace("5.1.1", "4.2.2"),
      ),
    );
    assert.equal(
      (await one("select state from deliveries where id=$1", [id])).state,
      "delayed",
    );
    assert.equal((await one("select count(*)::int n from suppressed")).n, 0);
    await check(valid);
    await check(valid);
    assert.equal(
      (
        await one(
          "select reason from suppressed where email='user@example.org'",
        )
      ).reason,
      "5.1.1",
    );
    const verified = await one(
      "select state,events from deliveries where id=$1",
      [id],
    );
    assert.equal(verified.state, "bounced");
    assert.equal(verified.events.length, 3);
    assert.equal(verified.events.at(-1).authenticated, true);
  },
);
