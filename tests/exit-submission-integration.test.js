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
    await add("Domains", "example.net", {});
    await add("Identities", "sender@example.net", {});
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
        }[type];
        const body = dns.encode({
          type: "response",
          id,
          questions,
          flags: name === "invalid.example.net" ? 3 : 0,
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
    await assert.rejects(
      client.sendMail({
        ...message,
        to: "refused@invalid.example.net",
        cc: undefined,
        bcc: undefined,
      }),
      { responseCode: 554 },
    );
    await new Promise((resolve) => controller.close(resolve));
    await assert.rejects(client.sendMail(message), { responseCode: 451 });
    assert.equal(
      (await one("select count(*)::int as count from messages")).count,
      1,
    );
  },
);
