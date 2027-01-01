import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { simpleParser } from "mailparser";
import nodemailer from "nodemailer";
import { SMTPServer } from "smtp-server";
import { routingDelay, routingMaxAge } from "../retry.js";
import {
  classify,
  blockScopes,
  retryTransition,
  penalty,
  providerAliases,
  selectRoute,
  weight,
} from "../routing.js";

test("SMTP provider responses distinguish source reputation from message failures", () => {
  for (const [response, expected] of [
    [
      "421 4.7.28 Gmail has detected an unusual rate of unsolicited mail originating from your IP address",
      "RATE_LIMIT",
    ],
    [
      "550 5.7.1 Unfortunately, messages from [192.0.2.12] weren't sent. Please contact your Internet service provider since part of their network is on our block list (S3140).",
      "NETWORK_BLOCK",
    ],
    [
      "421 4.7.0 [TSS04] Messages from 192.0.2.12 temporarily deferred due to unexpected volume or user complaints",
      "RATE_LIMIT",
    ],
    [
      "554 5.7.1 Client host [192.0.2.12] blocked using zen.spamhaus.org",
      "IP_BLOCK",
    ],
    ["451 4.7.1 Client host [192.0.2.12] greylisted", "GREYLIST"],
    [
      "550 5.7.1 Client host blocked by Barracuda Reputation Block List",
      "IP_BLOCK",
    ],
    [
      "550 5.1.1 The email account that you tried to reach does not exist",
      "UNKNOWN_USER",
    ],
    ["552 5.2.2 Mailbox full", "RECIPIENT_FAILURE"],
    ["552 5.3.4 Message too large", "CONTENT_OR_AUTH"],
    ["550 5.7.1 Message rejected due to content", "CONTENT_OR_AUTH"],
    [
      "550 5.7.26 Unauthenticated email from example.org is not accepted due to domain's DMARC policy",
      "CONTENT_OR_AUTH",
    ],
    ["421 4.3.2 Service not available", "OTHER_TEMPORARY"],
    ["550 5.7.1 Access denied", "UNCLEAR_5XX"],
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
    "OTHER_TEMPORARY",
  );
  assert.equal(
    classify({ state: "blocked", status: "4.7.1" }),
    "OTHER_TEMPORARY",
  );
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

test("cooldown ladder caps at 24 hours and expired scopes are probed", () => {
  let current;
  for (const hours of [1, 4, 12, 24, 24]) {
    current = penalty(current, 0);
    assert.equal(+current.cooldown, hours * 3600000);
  }
  const routes = new Map([
    ["b", { cooldown: new Date(200), probe: true, strikes: 4 }],
  ]);
  const exits = [{ name: "a" }, { name: "b" }];
  assert.equal(selectRoute(exits, routes, 0, 100).node.name, "a");
  assert.equal(
    selectRoute(exits, routes, 0, 200).reason,
    "Cooldown recovery probe",
  );
  assert.equal(weight(current.strikes), 4);
});

test("transitions pin greylisting, rate limits and lost DATA, and cap ambiguous 5xx", () => {
  for (const category of ["GREYLIST", "RATE_LIMIT", "LOST_AFTER_DATA"])
    assert.equal(retryTransition({}, category, "a", "AS20").pin, "a");
  assert.equal(
    retryTransition(
      { pinned_exit: "a", pin_reason: "LOST_AFTER_DATA" },
      "IP_BLOCK",
      "a",
      "AS20",
    ).pin,
    "a",
  );
  assert.equal(
    retryTransition({ uncertain: true }, "UNCLEAR_5XX", "a", "AS20").unclear,
    true,
  );
  assert.equal(
    retryTransition({ unclear_retry_used: true }, "UNCLEAR_5XX", "b", "AS30")
      .state,
    "failed",
  );
  for (const category of [
    "UNKNOWN_USER",
    "RECIPIENT_FAILURE",
    "CONTENT_OR_AUTH",
  ])
    assert.equal(retryTransition({}, category, "a", "AS20").state, "failed");
  assert.equal(
    retryTransition({}, "OTHER_TEMPORARY", "a", "AS20").alternate,
    undefined,
  );
  assert.equal(retryTransition({}, "ACCEPTED", "a", "AS20").state, "accepted");
  assert.equal(
    classify({ state: "unknown", lostAfterData: true }),
    "LOST_AFTER_DATA",
  );
  assert.equal(
    classify({ state: "unknown", lostAfterData: false }),
    "OTHER_TEMPORARY",
  );
  assert.deepEqual(
    Array.from({ length: 8 }, (_, index) => routingDelay(index + 1) / 60000),
    [5, 12, 20, 45, 120, 240, 240, 240],
  );
  assert.equal(routingDelay(1, true) / 60000, 240);
  assert.equal(routingMaxAge({}) / 3600000, 48);
});

test("route choice skips a tried ASN, limits distinct exits and never moves a pinned retry", () => {
  const nodes = [
    { name: "a", network: "AS20" },
    { name: "b", network: "AS20" },
    { name: "c", network: "AS30" },
  ];
  const states = new Map();
  assert.equal(
    selectRoute(nodes, states, 0, 100, {
      tried_exits: ["a"],
      tried_networks: ["AS20"],
    }).node.name,
    "c",
  );
  assert.equal(
    selectRoute(nodes, states, 0, 100, { tried_exits: ["x", "y", "z"] })
      .fallback,
    true,
  );
  states.set("a", { cooldown: new Date(200) });
  const pinned = { pinned_exit: "a", pin_reason: "LOST_AFTER_DATA" };
  assert.equal(
    selectRoute(nodes, states, 0, 100, pinned).waiting,
    "Provider cooldown",
  );
  assert.equal(selectRoute(nodes, states, 0, 200, pinned).node.name, "a");
  assert.equal(
    selectRoute(nodes.slice(1), states, 0, 200, pinned).fallback,
    undefined,
  );
  assert.deepEqual(blockScopes("Blocked using zen.spamhaus.org", "IP_BLOCK"), [
    "domain",
    "global",
  ]);
  assert.deepEqual(blockScopes("Client IP blocked", "IP_BLOCK", 2), [
    "domain",
    "provider",
  ]);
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
    const { init, add, one, q, pool, put } = await import("../db.js");
    const { tick } = await import("../queue.js");
    const {
      providerFor,
      routingRows,
      routingStats,
      updateRoute,
      routingTransaction,
      recordRoute,
      routeStates,
      pausedCustomer,
      resumeCustomer,
    } = await import("../routing-store.js");
    t.after(() => pool.end());
    await init();
    const { hookSchema } = await import("../hooks.js");
    await q(hookSchema);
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
              Object.assign(
                Error(
                  "4.7.0 Client IP temporarily blocked due to poor reputation",
                ),
                {
                  responseCode: 421,
                },
              ),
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
      blocklist: async () => ({ status: "clear", lists: [], references: [] }),
      network: async (node) =>
        node.name === "a.example.org" ? "AS20" : "AS30",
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
    assert.ok(deferred.due <= new Date());
    assert.equal(attempts.length, 1);
    const sibling = await providerFor("sibling.example.net", [
      { host: "mx2.provider.example", address: "192.0.2.21" },
    ]);
    assert.equal(
      sibling.states.get("a.example.org").classification,
      "IP_BLOCK",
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
      "insert into routing_blocks(target,scope,value,strikes,cooldown) values('exit:b.example.org','provider',$1,1,now()+interval '45 minutes')",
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
    assert.equal(accepted.events[1].reason, "Alternate network");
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

    const record = (domain, exit, classification, response, network = "AS20") =>
      routingTransaction((db) =>
        recordRoute(db, {
          domain,
          exit,
          network,
          classification,
          response,
          customer: "api:1:fixture",
          sender: "mail@sender.example.org",
          ref: "ref",
        }),
      );
    await record(
      "recipient.example.net",
      "a.example.org",
      "IP_BLOCK",
      "4.7.0 Client IP blocked",
    );
    await record(
      "sibling.example.net",
      "a.example.org",
      "IP_BLOCK",
      "4.7.0 Client IP blocked",
    );
    const shared = await routeStates(sibling, "vanity.example.net", [
      { name: "a.example.org", network: "AS20" },
    ]);
    assert.ok(shared.get("a.example.org").cooldown > Date.now());
    await record(
      "sibling.example.net",
      "a.example.org",
      "NETWORK_BLOCK",
      "5.7.1 ASN AS20 blocked",
    );
    const sameAsn = await routeStates(sibling, "vanity.example.net", [
      { name: "peer.example.org", network: "AS20" },
    ]);
    assert.ok(sameAsn.get("peer.example.org").cooldown > Date.now());
    await record(
      "sibling.example.net",
      "b.example.org",
      "IP_BLOCK",
      "blocked using zen.spamhaus.org",
      "AS30",
    );
    assert.equal(
      (
        await one(
          "select count(*)::int n from routing_blocks where scope='global'",
        )
      ).n,
      1,
    );
    assert.equal(await pausedCustomer("api:1:fixture"), undefined);
    await record(
      "sibling.example.net",
      "third.example.org",
      "IP_BLOCK",
      "5.7.1 Client IP blocked",
      "AS40",
    );
    assert.ok(await pausedCustomer("api:1:fixture"));
    await resumeCustomer("api:1:fixture");
    assert.equal(await pausedCustomer("api:1:fixture"), undefined);
    await q("update routing_blocks set cooldown=now()-interval '1 second'");
    const probation = await routeStates(sibling, "sibling.example.net", [
      { name: "a.example.org", network: "AS20" },
    ]);
    assert.ok(probation.get("a.example.org").probe);
    await record(
      "sibling.example.net",
      "a.example.org",
      "ACCEPTED",
      "250 queued",
    );
    assert.equal(
      (
        await one(
          "select count(*)::int n from routing_blocks where target='network:AS20'",
        )
      ).n,
      0,
    );

    await q("delete from routing_blocks");
    await q(`update deliveries set state='deferred',due=now(),attempts=0,next_check=null,
      pinned_exit=null,pinned_ip=null,pin_reason=null,tried_exits='{}',tried_networks='{}' where id='d'`);
    const pinnedAttempts = [];
    const pinOptions = {
      ...options,
      send: async (exit) => {
        pinnedAttempts.push(exit.name);
        return pinnedAttempts.length === 1
          ? { state: "unknown", lostAfterData: true }
          : { state: "accepted", code: 250 };
      },
    };
    await tick(pinOptions);
    assert.equal(
      (await one("select pin_reason from deliveries where id='d'")).pin_reason,
      "LOST_AFTER_DATA",
    );
    await q("update deliveries set due=now() where id='d'");
    await tick(pinOptions);
    assert.equal(pinnedAttempts.length, 2);
    assert.equal(pinnedAttempts[0], pinnedAttempts[1]);
    await q(`update deliveries set state='deferred',due=now(),next_check=null,
      tried_exits=array['x','y','z'] where id='d'`);
    await tick(pinOptions);
    assert.equal(
      (await one("select waiting_for from deliveries where id='d'"))
        .waiting_for,
      "No untried network",
    );
    await put("RoutingFallback", {
      host: "relay.example.org",
      port: 587,
      tls: "starttls",
    });
    await q("update deliveries set next_check=null where id='d'");
    await tick({
      ...pinOptions,
      relaySend: async () => ({ state: "accepted", code: 250 }),
    });
    const fallback = await one(
      "select events->-1->>'node' node,state from deliveries where id='d'",
    );
    assert.deepEqual(fallback, { node: "Fallback relay", state: "accepted" });

    await q(
      "update deliveries set state='deferred',due=now(),routing_started=now()-interval '48 hours' where id='d'",
    );
    await tick(options);
    assert.equal(
      (await one("select state from deliveries where id='d'")).state,
      "expired",
    );
  },
);
