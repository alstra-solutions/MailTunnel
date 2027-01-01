import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { simpleParser } from "mailparser";
import nodemailer from "nodemailer";
import { SMTPServer } from "smtp-server";
import {
  classify,
  penalty,
  providerAliases,
  selectRoute,
  weight,
} from "../routing.js";

test("SMTP provider responses distinguish source reputation from message failures", () => {
  for (const [response, expected] of [
    [
      "421 4.7.28 Gmail has detected an unusual rate of unsolicited mail originating from your IP address",
      "reputation",
    ],
    [
      "550 5.7.1 Unfortunately, messages from [192.0.2.12] weren't sent. Please contact your Internet service provider since part of their network is on our block list (S3140).",
      "reputation",
    ],
    [
      "421 4.7.0 [TSS04] Messages from 192.0.2.12 temporarily deferred due to unexpected volume or user complaints",
      "reputation",
    ],
    [
      "554 5.7.1 Client host [192.0.2.12] blocked using zen.spamhaus.org",
      "reputation",
    ],
    ["451 4.7.1 Client host [192.0.2.12] greylisted", "reputation"],
    [
      "550 5.7.1 Client host blocked by Barracuda Reputation Block List",
      "reputation",
    ],
    [
      "550 5.1.1 The email account that you tried to reach does not exist",
      "recipient",
    ],
    ["552 5.2.2 Mailbox full", "recipient"],
    ["552 5.3.4 Message too large", "content"],
    ["550 5.7.1 Message rejected due to content", "content"],
    [
      "550 5.7.26 Unauthenticated email from example.org is not accepted due to domain's DMARC policy",
      "authentication",
    ],
    ["421 4.3.2 Service not available", "other"],
    ["550 5.7.1 Access denied", "other"],
  ]) {
    const [code, status] = response.split(" ");
    assert.equal(
      classify({ code: Number(code), status, response }),
      expected,
      response,
    );
  }
  assert.equal(
    classify({ state: "deferred", network: "ECONNREFUSED" }),
    "network",
  );
  assert.equal(classify({ state: "blocked", status: "4.7.1" }), "other");
});

test("registrable domains, hostnames and normalized addresses identify shared MX infrastructure", () => {
  const aliases = providerAliases([
    { host: "mx1.provider.co.uk", address: "2600:0::12" },
  ]);
  const sibling = providerAliases([
    { host: "mx2.provider.co.uk", address: "2600::13" },
  ]);
  const vanity = providerAliases([
    { host: "mx.vanity.example", address: "2600::12" },
  ]);
  assert.deepEqual(
    aliases.filter((alias) => sibling.includes(alias)),
    ["domain:provider.co.uk"],
  );
  assert.deepEqual(
    aliases.filter((alias) => vanity.includes(alias)),
    ["ip:2600:0:0:0:0:0:0:12"],
  );
  assert.ok(aliases.includes("host:mx1.provider.co.uk"));
});

test("cooldown doubles, caps, expires, and successes restore weight gradually", () => {
  let current = penalty(null, "reputation", 0);
  assert.equal(+current.cooldown, 3600000);
  current = penalty(current, "network", 0);
  assert.equal(+current.cooldown, 7200000);
  assert.equal(+penalty({ strikes: 8 }, "reputation", 0).cooldown, 86400000);
  assert.equal(weight(current.strikes), 6);
  current = penalty(current, "accepted");
  assert.equal(weight(current.strikes), 7);
  assert.equal(weight(penalty(current, "accepted").strikes), 8);
});

test("weighted routing honors cooldowns and overrides", () => {
  const exits = [{ name: "a" }, { name: "b" }];
  const routes = new Map([["a", { strikes: 4 }]]);
  const selected = Array.from(
    { length: 12 },
    (_, index) => selectRoute(exits, routes, index, 100).node.name,
  );
  assert.equal(selected.filter((name) => name === "a").length, 4);
  routes.set("a", { mode: "pin", cooldown: new Date(200) });
  routes.set("b", { cooldown: new Date(300) });
  const hold = selectRoute(exits, routes, 0, 100);
  assert.equal(hold.waiting, "Provider cooldown");
  assert.equal(+hold.until, 200);
  assert.equal(selectRoute(exits, routes, 0, 200).node.name, "a");
  routes.set("a", { mode: "exclude" });
  assert.equal(selectRoute(exits, routes, 0, 300).node.name, "b");
});

test(
  "the queue reroutes a temporary provider rejection through a second fake exit",
  {
    skip: !process.env.TEST_ROUTING,
  },
  async (t) => {
    process.env.ORIGIN ||= "https://controller.example.org";
    process.env.BOUNCE_MODE = "mailbox";
    const url = new URL(process.env.DATABASE_URL);
    assert.equal(url.hostname, "127.0.0.1");
    assert.equal(url.pathname, "/routingfixture");
    const { init, add, one, q, pool } = await import("../db.js");
    const { tick } = await import("../queue.js");
    const { providerFor, routingRows, routingStats, updateRoute } =
      await import("../routing-store.js");
    t.after(() => pool.end());
    await init();
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    await add("Domains", "sender.example.org", {
      private: privateKey.export({ format: "pem", type: "pkcs8" }),
    });
    await add("Identities", "mail@sender.example.org", {});
    for (const name of ["a.example.org", "b.example.org"])
      await add("Exit Nodes", name, {
        paused: false,
        verified: true,
        authorized: true,
        ip: "192.0.2.12",
      });
    await q(
      "insert into messages(ref,sender,body) values('ref','mail@sender.example.org',$1)",
      [
        {
          from: "mail@sender.example.org",
          to: "user@recipient.example.net",
          text: "Fixture",
          messageId: "<fixture@sender.example.org>",
        },
      ],
    );
    await q(
      "insert into deliveries(id,ref,recipient) values('d','ref','user@recipient.example.net')",
    );
    const attempts = [];
    const provider = new SMTPServer({
      disabledCommands: ["AUTH", "STARTTLS"],
      onData(stream, session, callback) {
        simpleParser(stream).then((message) => {
          attempts.push({
            exit: session.hostNameAppearsAs,
            id: message.messageId,
          });
          if (session.hostNameAppearsAs === "a.example.org")
            callback(
              Object.assign(Error("4.7.0 Client IP rate limited"), {
                responseCode: 421,
              }),
            );
          else callback(null, "queued");
        }, callback);
      },
    });
    await new Promise((resolve) => provider.listen(0, "127.0.0.1", resolve));
    t.after(() => new Promise((resolve) => provider.close(resolve)));
    const routes = [{ host: "mx1.provider.example", address: "192.0.2.20" }];
    const options = {
      inspect: async () => [{ ok: true }],
      resolve: async () => routes,
      send: async (exit, job) => {
        const smtp = nodemailer.createTransport({
          name: exit.name,
          host: "127.0.0.1",
          port: provider.server.address().port,
          ignoreTLS: true,
        });
        try {
          const result = await smtp.sendMail({
            envelope: { from: job.from, to: [job.to] },
            raw: Buffer.from(job.raw, "base64"),
          });
          return { state: "accepted", code: 250, response: result.response };
        } catch (error) {
          assert.equal(error.responseCode, 421);
          return {
            state: "blocked",
            code: error.responseCode,
            status: "4.7.0",
            response: error.response,
          };
        } finally {
          smtp.close();
        }
      },
    };
    await tick(options);
    const deferred = await one("select * from deliveries where id='d'");
    assert.equal(deferred.state, "deferred");
    assert.ok(deferred.due > new Date(Date.now() + 29 * 60000));
    await tick(options);
    assert.equal(attempts.length, 1);
    const sibling = await providerFor("sibling.example.net", [
      { host: "mx2.provider.example", address: "192.0.2.21" },
    ]);
    assert.equal(
      sibling.states.get("a.example.org").classification,
      "reputation",
    );
    const vanity = await providerFor("vanity.example.net", [
      { host: "mx.other.example", address: "192.0.2.20" },
    ]);
    assert.equal(vanity.provider, sibling.provider);
    const unrelated = await providerFor("unrelated.example.net", [
      { host: "mx.unrelated.example", address: "192.0.2.22" },
    ]);
    assert.equal(unrelated.states.size, 0);
    await q(
      "insert into routing_exits(provider,exit,cooldown) values($1,'b.example.org',now()+interval '45 minutes')",
      [sibling.provider],
    );
    await q("update deliveries set due=now() where id='d'");
    await tick(options);
    const cooling = await one("select * from deliveries where id='d'");
    assert.equal(cooling.waiting_for, "Provider cooldown");
    assert.equal(cooling.attempts, 1);
    assert.equal(attempts.length, 1);
    assert.ok(cooling.next_check > new Date(Date.now() + 44 * 60000));
    await updateRoute(sibling.provider, "b.example.org", "clear");
    await tick(options);
    assert.deepEqual(attempts, [
      { exit: "a.example.org", id: "<fixture@sender.example.org>" },
      { exit: "b.example.org", id: "<fixture@sender.example.org>" },
    ]);
    const accepted = await one("select * from deliveries where id='d'");
    assert.equal(accepted.state, "accepted");
    assert.equal(accepted.events[1].reason, "Provider cooldown");
    assert.deepEqual(await routingStats(), { cooldowns: 1, reroutes: 1 });
    assert.ok(
      (await routingRows()).some(
        (row) => row.cooldown && row.domains.length === 3,
      ),
    );
    assert.equal(
      await updateRoute(sibling.provider, "a.example.org", "clear"),
      1,
    );
    assert.equal((await routingStats()).cooldowns, 0);
  },
);
