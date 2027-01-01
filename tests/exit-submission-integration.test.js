import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer, request } from "node:https";
import test from "node:test";
import tls from "node:tls";
import dns from "dns-packet";
import express from "express";
import nodemailer from "nodemailer";

test(
  "paired local exit queues mail and passes back policy and outage replies",
  {
    skip: !process.env.TEST_EXIT_SUBMISSION_PEM,
    timeout: 20000,
  },
  async (t) => {
    assert.equal(
      new URL(process.env.DATABASE_URL).pathname,
      "/exit_submission_fixture",
    );
    assert.equal(new URL(process.env.DATABASE_URL).hostname, "127.0.0.1");
    const { gateway } = await import("../../MailTunnel-Exit/server.js");
    const { submissionBridge, submissionListener } =
      await import("../../MailTunnel-Exit/submission.js");
    const { add, find, get, hash, init, one, pool, q } =
      await import("../db.js");
    const { exitIntake, exitSubmissionRoute } =
      await import("../exit-submission.js");
    const { submission } = await import("../mail.js");
    const { dispatch } = await import("../queue.js");
    const pem = readFileSync(process.env.TEST_EXIT_SUBMISSION_PEM);
    const ca = readFileSync(process.env.NODE_EXTRA_CA_CERTS);
    const exitHost = "exit.example.net";
    const controllerHost = "controller.example.net";

    t.after(() => pool.end());
    await init();
    await add("SMTP", "fixture", { hash: hash("fixture-password") });
    await add("Domains", "example.net", { public: "FIXTURE" });
    await add("Domains", "unverified.example.net", { public: "OTHER" });
    await add("Exit Nodes", exitHost, {
      ip: "127.0.0.1",
      verified: true,
      paused: true,
      submission: true,
    });
    await q(
      "insert into suppressed(email,reason) values('hidden@recipient.example.net','fixture')",
    );

    const originalConnect = tls.connect;
    t.mock.method(tls, "connect", function (options, ...args) {
      if (options.port !== 853) return originalConnect(options, ...args);
      const socket = new EventEmitter();
      socket.setTimeout = () => {};
      socket.destroy = () => {};
      socket.write = (query) => {
        const { id, questions } = dns.decode(query.subarray(2));
        const [{ name, type }] = questions;
        const data = {
          MX: { preference: 10, exchange: "mx.recipient.example.net" },
          A: "8.8.8.8",
          TXT:
            name === "mt._domainkey.example.net" &&
            "v=DKIM1; k=rsa; p=FIXTURE",
        }[type];
        const body = dns.encode({
          type: "response",
          id,
          questions,
          flags: /^(invalid|outage)\./.test(name)
            ? name.startsWith("invalid") ? 3 : 2
            : 0,
          answers: data ? [{ name, type, ttl: 60, data }] : [],
        });
        const length = Buffer.alloc(2);
        length.writeUInt16BE(body.length);
        socket.emit("data", Buffer.concat([length, body]));
      };
      queueMicrotask(args[0]);
      return socket;
    });

    async function listen(server) {
      server.listen(0, "127.0.0.1");
      await once(server.server || server, "listening");
      t.after(() => server.close());
      return (server.server || server).address().port;
    }
    const controllerSmtp = submission(pem);
    const exit = gateway(exitHost, (await get("pair")).public, () => {
      assert.fail("The test must not dispatch outbound mail");
    });
    t.after(() => exit.emit("close"));
    const gatewayPort = await listen(
      createServer({ key: pem, cert: pem }, (req, res) => {
        exit.emit("request", req, res);
      }),
    );
    const intake = exitIntake(
      () => controllerSmtp,
      find,
      (node, command) => dispatch({ ...node, port: gatewayPort }, command),
    );
    t.after(intake.close);
    const app = express();
    exitSubmissionRoute(app, intake);
    const controller = createServer({ key: pem, cert: pem }, app);
    const controllerPort = await listen(controller);
    const send = submissionBridge(
      exitHost,
      controllerHost,
      (options, callback) =>
        request(
          {
            ...options,
            hostname: "127.0.0.1",
            port: controllerPort,
            lookup: undefined,
            servername: controllerHost,
            ca,
          },
          callback,
        ),
    );
    const port = await listen(
      submissionListener(exitHost, pem, false, send, {
        clients: 0,
        data: 0,
        peers: new Map(),
      }),
    );
    const client = nodemailer.createTransport({
      host: "127.0.0.1",
      port,
      requireTLS: true,
      tls: { ca, servername: exitHost },
      auth: { user: "fixture", pass: "fixture-password" },
    });
    t.after(() => client.close());
    const message = {
      from: "sender@example.net",
      to: "visible@recipient.example.net",
      cc: "copy@recipient.example.net",
      bcc: "hidden@recipient.example.net",
      subject: "Offline fixture",
      text: "Queued centrally",
      attachments: [{ filename: "fixture.txt", content: "Attachment" }],
    };
    const result = await client.sendMail(message);
    assert.match(result.response, /^250 Queued [a-f0-9]{24}$/);
    const ref = result.response.split(" ").at(-1);
    const row = await one("select * from messages where ref=$1", [ref]);
    const campaign = await client.sendMail({
      // No identity is registered, and the return path differs from From.
      envelope: {
        from: "return@other.example.com",
        to: "visible@recipient.example.net",
      },
      from: "Örg News <anything@example.net>",
      to: "visible@recipient.example.net",
      subject: "Campaign",
      text: "Plain",
      html: "<p>HTML</p>",
      messageId: "<abcdefghijklmnopqrstuvwx@example.net>",
      headers: {
        "List-Unsubscribe": "<https://lists.example.net/subscription/a/b>",
        "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        "X-Listmonk-Campaign": "3a8d681c-0c83-4f5e-932a-f756da2a194a",
        "X-Listmonk-Subscriber": "01071ec5-0af0-4c0c-a916-2b8c40adecd4",
        "X-Report-Abuse": "https://lists.example.net/abuse",
        "Feedback-ID": "1:news",
        Precedence: "bulk",
      },
    });
    const stored = await one("select body from messages where ref=$1", [
      campaign.response.split(" ").at(-1),
    ]);
    const passed = Object.fromEntries(stored.body.rawHeaders);
    assert.equal(
      passed["List-Unsubscribe"],
      "<https://lists.example.net/subscription/a/b>",
    );
    assert.equal(passed["X-Report-Abuse"], "https://lists.example.net/abuse");
    assert.equal(passed["Feedback-ID"], "1:news");
    assert.equal(passed.Precedence, "bulk");
    // A recipient DNS outage must not lose mail from a client without retries.
    await client.sendMail({
      ...message,
      to: "later@outage.example.net",
      cc: undefined,
      bcc: undefined,
    });
    assert.equal(stored.body.html.trim(), "<p>HTML</p>");
    await q("delete from deliveries where ref<>$1", [ref]);
    await q("delete from messages where ref<>$1", [ref]);
    assert.equal(row.submission_exit, exitHost);
    assert.equal(
      row.body.attachments[0].content,
      Buffer.from("Attachment").toString("base64"),
    );
    assert.deepEqual(
      await q("select recipient,state from deliveries order by recipient"),
      [
        { recipient: "copy@recipient.example.net", state: "queued" },
        { recipient: "hidden@recipient.example.net", state: "suppressed" },
        { recipient: "visible@recipient.example.net", state: "queued" },
      ],
    );
    const direct = nodemailer.createTransport({
      host: "127.0.0.1",
      port: await listen(submission(pem, false)),
      requireTLS: true,
      tls: { ca, servername: exitHost },
      auth: { user: "fixture", pass: "fixture-password" },
    });
    t.after(() => direct.close());
    const single = { ...message, cc: undefined, bcc: undefined };
    for (const [change, responseCode, reason] of [
      [
        { from: "news@sub.example.net" },
        550,
        /5\.7\.1 Sender domain sub\.example\.net is not added/,
      ],
      [
        { from: "sender@unknown.example.com" },
        550,
        /5\.7\.1 Sender domain unknown\.example\.com is not added/,
      ],
      [
        { from: "news@unverified.example.net" },
        550,
        /5\.7\.1 Sender domain unverified\.example\.net is added but not verified/,
      ],
      [
        { to: "refused@invalid.example.net" },
        550,
        /5\.1\.2 Recipient domain invalid\.example\.net does not exist/,
      ],
      [
        { raw: "From: sender@example.net\r\nFrom: b@example.net\r\n\r\nx" },
        554,
        /5\.6\.0 Message has more than one From header/,
      ],
    ])
      for (const [transport, via] of [
        [client, exitHost],
        [direct, null],
      ]) {
        await assert.rejects(
          transport.sendMail({
            ...single,
            ...change,
            ...(change.raw && {
              envelope: {
                from: "sender@example.net",
                to: "visible@recipient.example.net",
              },
            }),
          }),
          (error) =>
            error.responseCode === responseCode && reason.test(error.response),
        );
        const [logged] = await q(
          "select * from submission_refusals order by created desc limit 1",
        );
        assert.equal(logged.code, responseCode);
        assert.match(logged.reason, reason);
        assert.equal(logged.credential, "fixture");
        assert.equal(logged.submission_exit, via);
        assert.match(logged.recipient, /@/);
        assert.match(logged.sender, /@/);
      }

    // A controller fault must leave the message with the client.
    const connect = pool.connect;
    t.mock.method(pool, "connect", function (...args) {
      // pool.query passes a callback, enqueue awaits the client.
      if (args.length) return connect.apply(this, args);
      throw new TypeError("private detail");
    });
    for (const transport of [client, direct])
      await assert.rejects(
        transport.sendMail(single),
        (error) =>
          error.responseCode === 451 && !/private/.test(error.response),
      );
    pool.connect.mock.restore();

    await assert.rejects(
      nodemailer
        .createTransport({
          ...client.options,
          auth: { user: "fixture", pass: "wrong" },
        })
        .sendMail({ ...single, from: "news@example.net" }),
      (error) =>
        error.responseCode === 535 && !/identity|example/.test(error.response),
    );
    await new Promise((resolve) => controller.close(resolve));
    await assert.rejects(client.sendMail(message), { responseCode: 451 });
    assert.equal(
      (await one("select count(*)::int as count from messages")).count,
      1,
    );
  },
);
