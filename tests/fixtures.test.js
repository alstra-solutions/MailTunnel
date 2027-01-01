import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { createHmac, generateKeyPairSync } from "node:crypto";
import { SMTPServer } from "smtp-server";
import { simpleParser } from "mailparser";
import nodemailer from "nodemailer";
import { render, scheduled } from "../templates.js";
test("Maileroo template loops, helpers, escaping and relative scheduling", () => {
  assert.equal(
    render(
      '{{#each names}}{{#if (ne this "skip")}}{{uppercase this}}{{/if}}{{/each}}',
      { names: ["skip", "a&b"] },
      true,
    ),
    "A&amp;B",
  );
  assert.equal(
    render('{{formatDate date "Y-m-d"}}', { date: "2025-02-01" }),
    "2025-02-01",
  );
  assert.equal(render("{{raw value}}", { value: "<span>" }, true), "<span>");
  assert.ok(scheduled("in 2 hours") > new Date(Date.now() + 3600000));
  assert.throws(() => scheduled("never-a-date"));
});
test(
  "isolated signed HTTPS exit, DKIM MIME, verified STARTTLS, webhooks and both update hooks",
  { skip: !process.env.TEST_FIXTURE_PEM },
  async (t) => {
    const { gateway } = await import("../../MailTunnel-Exit/server.js");
    const { deliver } = await import("../../MailTunnel-Exit/delivery.js");
    const { get, one, q, init, add } = await import("../db.js");
    const { dispatch, tick } = await import("../queue.js");
    const { sendEvent } = await import("../hooks.js");
    const { update } = await import("../updates.js");
    const { listeners } = await import("../certificates.js");
    const pem = readFileSync(process.env.TEST_FIXTURE_PEM);
    const host = "exit.example.org",
      address = "127.0.0.1";
    async function bind(server) {
      await new Promise((r) => server.listen(0, address, r));
      t.after(() => server.close());
      return (server.server || server).address().port;
    }
    let received = [],
      updates = 0,
      events = 0;
    let smtp = new SMTPServer({
      key: pem,
      cert: pem,
      disabledCommands: ["AUTH"],
      disableReverseLookup: true,
      onData(stream, session, cb) {
        simpleParser(stream)
          .then((m) => {
            received.push({
              m,
              secure: session.secure,
              recipient: session.envelope.rcptTo[0].address,
            });
            cb();
          })
          .catch(cb);
      },
    });
    let port = await bind(smtp);
    let pair = await get("pair");
    let exit = gateway(host, pair.public, (job, name) =>
      deliver(job, name, async () => [{ host, address }], { port }),
    );
    t.after(() => exit.emit("close"));
    let gatewayPort = await bind(
      createServer({ key: pem, cert: pem }, (req, res) =>
        exit.emit("request", req, res),
      ),
    );
    let node = { name: host, detail: { ip: address }, port: gatewayPort };
    const previous = process.env.BOUNCE_MODE;
    process.env.BOUNCE_MODE = "mailbox";
    t.after(() => {
      if (previous) process.env.BOUNCE_MODE = previous;
      else delete process.env.BOUNCE_MODE;
    });
    let row = await one(
      "select * from messages join deliveries using(ref) where owner='smtp:listmonk' and state='queued' order by created desc limit 1",
    );
    assert.ok(row, "submit a Listmonk fixture first");
    let privateKey = generateKeyPairSync("rsa", {
      modulusLength: 2048,
    }).privateKey.export({ type: "pkcs8", format: "pem" });
    if (!process.env.DATABASE_URL.endsWith("/queuefixture"))
      throw Error("Use the isolated queuefixture database");
    await init();
    assert.equal(
      (await q("select * from resources where kind='Exit Nodes'")).length,
      0,
    );
    await q(
      "update resources set detail=$1 where kind='Domains' and name='example.org'",
      [{ private: privateKey }],
    );
    await q(
      "update deliveries set due='2000-01-01',next_check=null where id=$1",
      [row.id],
    );
    await add("Exit Nodes", host, {
      ip: address,
      paused: true,
      verified: true,
      authorized: true,
    });
    t.after(() =>
      q("delete from resources where kind='Exit Nodes' and name=$1", [host]),
    );
    await tick();
    assert.equal(
      (await one("select waiting_for from deliveries where id=$1", [row.id]))
        .waiting_for,
      "Enabled exit",
    );
    assert.equal(received.length, 0);
    await q(
      "update resources set detail=detail||jsonb_build_object('paused',false) where kind='Exit Nodes' and name=$1",
      [host],
    );
    await q("update deliveries set next_check=null where id=$1", [row.id]);
    let fixture = {
      blocklist: async () => ({ status: "clear", lists: [], references: [] }),
      inspect: async () => [{ ok: true }],
      send: async (target, job) => {
        assert.equal(target.name, host);
        assert.equal(job.to, row.recipient);
        return dispatch(node, job);
      },
    };
    await Promise.all([tick(fixture), tick(fixture)]);
    let outcome = await one(
      "select state,attempts,events from deliveries where id=$1",
      [row.id],
    );
    assert.equal(outcome.state, "accepted");
    assert.equal(outcome.attempts, 1);
    assert.equal(outcome.events.length, 1);
    assert.equal(received.length, 1);
    assert.ok(received[0].secure);
    assert.ok(received[0].m.headers.has("dkim-signature"));
    assert.equal(received[0].recipient, row.recipient);
    let receiver = createServer({ key: pem, cert: pem }, async (req, res) => {
      if (req.url === "/update" && req.method === "POST") updates++;
      if (req.url === "/event") {
        let body = "";
        for await (let c of req) body += c;
        if (
          req.headers["x-maileroo-signature"] ===
          createHmac("sha256", "fixture").update(body).digest("hex")
        )
          events++;
      }
      res.writeHead(204).end();
    });
    let hookPort = await bind(receiver);
    process.env.UPDATE_HOOK = "https://127.0.0.1:" + hookPort + "/update";
    await update(process.env.UPDATE_HOOK);
    await dispatch(node, { update: true });
    assert.equal(updates, 2);
    await assert.rejects(update("http://127.0.0.1"));
    await sendEvent(
      { secret: "fixture" },
      { event_type: "accepted" },
      async () => ({
        host: address,
        port: hookPort,
        servername: host,
        path: "/event",
      }),
    );
    assert.equal(events, 1);
    let service = listeners(pem);
    let challengePort = await bind(service.implicit);
    await service.challenge(
      { identifier: { value: process.env.SMTP_HOST } },
      { type: "tls-alpn-01" },
      "fixture",
    );
    let tls = await import("node:tls");
    for (let mode of ["acme-tls/1", "smtp"]) {
      let socket = tls.connect({
        host: address,
        port: challengePort,
        servername: process.env.SMTP_HOST,
        ALPNProtocols: [mode],
        rejectUnauthorized: mode === "smtp",
      });
      await new Promise((r, j) =>
        socket.once("secureConnect", r).once("error", j),
      );
      assert.equal(socket.alpnProtocol, mode);
      assert.equal(socket.authorized, mode === "smtp");
      socket.destroy();
    }
  },
);
test(
  "GreenMail SMTP/IMAP DSN correlation is idempotent",
  { skip: !process.env.TEST_MAIL_PASSWORD },
  async (t) => {
    let { scan } = await import("../mail.js");
    let { one, q, put, random } = await import("../db.js");
    let row = await one(
      "select ref from messages where owner='smtp:listmonk' limit 1",
    );
    let id = random(),
      recipient = id.slice(0, 15) + "@example.org";
    await q(
      "insert into deliveries(id,ref,recipient,state) values ($1,$2,$3,'accepted')",
      [id, row.ref, recipient],
    );
    let mailbox = "postmaster@example.org";
    let source = [
      "To: postmaster+" + id.slice(0, 24) + "@example.org",
      "From: mailer-daemon@example.org",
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
      "Final-Recipient: rfc822; " + recipient,
      "Action: failed",
      "Status: 5.1.1",
      "",
      "--sep--",
      "",
    ].join("\r\n");
    let control = async (host) => ({
      host: "127.0.0.1",
      port: host.startsWith("imap") ? 13993 : 13465,
      auth: { user: "postmaster", pass: process.env.TEST_MAIL_PASSWORD },
      tls: { rejectUnauthorized: false },
      secure: true,
      logger: false,
    });
    await nodemailer
      .createTransport(await control("smtp"))
      .sendMail({ envelope: { from: "", to: mailbox }, raw: source });
    assert.ok(!(await one("select * from config where k='Mailbox'")));
    await q("insert into config values ('Mailbox',$1)", [
      { address: mailbox, imap: "imap.example.org", smtp: "smtp.example.org" },
    ]);
    t.after(() => q("delete from config where k='Mailbox'"));
    await scan(true, control);
    await scan(true, control);
    let result = await one(
      "select state,jsonb_array_length(events) events,reason from deliveries left join suppressed on recipient=email where deliveries.id=$1",
      [id],
    );
    assert.deepEqual(result, { state: "accepted", events: 1, reason: null });
  },
);
test.after(async () => {
  if (process.env.TEST_FIXTURE_PEM || process.env.TEST_MAIL_PASSWORD)
    await (await import("../db.js")).pool.end();
});
test(
  "DSN lifecycle and feedback reports only affect matching recipients",
  { skip: !process.env.TEST_MAIL_PASSWORD },
  async () => {
    let { one, q, random } = await import("../db.js");
    let { dsn } = await import("../mail.js");
    let row = await one(
      "select ref from messages where owner='smtp:listmonk' limit 1",
    );
    let id = random(),
      recipient = id.slice(0, 15) + "@example.org";
    await q(
      "insert into deliveries(id,ref,recipient,state) values ($1,$2,$3,'accepted')",
      [id, row.ref, recipient],
    );
    let mailbox = "postmaster@example.org";
    const { signed, lookup } = await import("./report-fixture.js");
    async function report(format, fields) {
      let source = [
        "To: postmaster+" + id.slice(0, 24) + "@example.org",
        "From: mailer-daemon@example.org",
        "MIME-Version: 1.0",
        "Content-Type: multipart/report; report-type=" +
          format +
          "; boundary=sep",
        "",
        "--sep",
        "Content-Type: text/plain",
        "",
        "Report",
        "--sep",
        "Content-Type: message/" + format,
        "",
        ...fields,
        "",
        "--sep--",
        "",
      ].join("\r\n");
      await dsn(await signed(source), mailbox, lookup);
      return (await one("select state from deliveries where id=$1", [id]))
        .state;
    }
    let address = "Final-Recipient: rfc822; " + recipient;
    assert.equal(
      await report("delivery-status", [
        "Final-Recipient: rfc822; invalid@example.org",
        "Action: failed",
        "Status: 5.1.1",
      ]),
      "accepted",
    );
    assert.equal(
      await report("delivery-status", [
        address,
        "Action: delayed",
        "Status: 4.2.2",
      ]),
      "delayed",
    );
    assert.equal(
      await report("delivery-status", [
        address,
        "Action: delivered",
        "Status: 2.0.0",
      ]),
      "delivered",
    );
    assert.equal(
      await report("feedback-report", [
        "Feedback-Type: abuse",
        "Original-Rcpt-To: rfc822; " + recipient,
      ]),
      "complained",
    );
    assert.ok(
      await one("select 1 from suppressed where email=$1", [recipient]),
    );
  },
);
