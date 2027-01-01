import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";

test(
  "a listed exit is skipped for every provider until it is clear",
  { skip: !process.env.TEST_BLOCKLIST },
  async (t) => {
    process.env.ORIGIN ||= "https://controller.example.org";
    process.env.BOUNCE_MODE = "mailbox";
    const url = new URL(process.env.DATABASE_URL);
    assert.equal(url.hostname, "127.0.0.1");
    assert.equal(url.pathname, "/blocklistfixture");
    const { init, add, get, one, pool, q } = await import("../db.js");
    const { hookSchema } = await import("../hooks.js");
    const { tick } = await import("../queue.js");
    const { skippedExits, ...blocklist } = await import("../blocklist.js");
    const { blocklistRecords, blocklistStatus, checkDue, checkNow } = blocklist;
    const { setOverride } = blocklist;
    t.after(() => pool.end());
    await init();
    await q(hookSchema);

    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    await add("Domains", "sender.example.org", {
      private: privateKey.export({ format: "pem", type: "pkcs8" }),
    });
    await add("Webhooks", "alerts", {
      callback_url: "https://hooks.example.org/",
      domains: [],
      event_types: ["exit_blocklisted", "delivery_held_blocklist"],
    });
    const [a, b] = ["a.example.org", "b.example.org"];
    const ips = { [a]: "192.0.2.1", [b]: "192.0.2.2" };
    for (const name of [a, b])
      await add("Exit Nodes", name, {
        paused: false,
        verified: true,
        authorized: true,
        submission: true,
        ip: ips[name],
      });

    const results = { [a]: "listed", [b]: "clear" };
    let checks = [];
    const check = async ({ name }) => {
      checks.push(name);
      const status = results[name];
      return {
        status,
        lists: { listed: ["SBL"], policy: ["PBL"] }[status] || [],
        references:
          status === "listed"
            ? [{ reference: "SBL123", url: "https://check.spamhaus.org/x" }]
            : [],
        ...(status === "unknown" && { error: "Spamhaus did not answer" }),
      };
    };
    let sent = [];
    let reply = () => ({ state: "accepted", code: 250, response: "250 ok" });
    const options = {
      blocklist: check,
      inspect: async () => [{ ok: true }],
      network: async ({ name }) => (name === a ? "AS20" : "AS30"),
      resolve: async (domain) => [
        { host: "mx." + domain, address: "198.51.100." + domain.length },
      ],
      send: async (node) => {
        sent.push(node.name);
        return {
          ...reply(node),
          host: "mx.example.net",
          address: "198.51.100.9",
        };
      },
    };
    let count = 0;
    async function queue(domain = "one.example.net") {
      const id = "d" + ++count;
      await q("insert into messages(ref,sender,body) values($1,$2,$3)", [
        id,
        "mail@sender.example.org",
        {
          from: "mail@sender.example.org",
          to: "user@" + domain,
          text: "Fixture",
          messageId: "<" + id + "@sender.example.org>",
        },
      ]);
      await q("insert into deliveries(id,ref,recipient) values($1,$1,$2)", [
        id,
        "user@" + domain,
      ]);
      return id;
    }
    const delivery = (id) => one("select * from deliveries where id=$1", [id]);
    const events = async (type) =>
      (
        await q("select event from notifications where event->>'event_type'=$1", [
          type,
        ])
      ).length;
    const age = (time) =>
      q("update exit_blocklists set checked=now()-$1::interval", [time]);

    await t.test("checks an unchecked exit before the first send", async () => {
      for (const domain of ["one.example.net", "two.example", "3.example.com"])
        for (let i = 0; i < 3; i++) await queue(domain);
      for (let i = 0; i < 9; i++) await tick(options);
      assert.deepEqual(new Set(sent), new Set([b]));
      assert.equal(sent.length, 9);
      assert.deepEqual(checks.sort(), [a, b]);
      assert.equal(await events("exit_blocklisted"), 1);
      const [event] = (await delivery("d1")).events;
      assert.equal(event.mx_host, "mx.example.net");
      assert.equal(event.mx_address, "198.51.100.9");
      assert.equal(event.response, "250 ok");
    });

    await t.test("a failed check keeps a listing and shows unknown", async () => {
      results[a] = "unknown";
      await age("2 hours");
      await checkDue(check);
      const [row] = (await blocklistStatus()).exits;
      assert.equal(row.status, "unknown");
      assert.equal(row.skipped, true);
      assert.deepEqual(row.lists, ["SBL"]);
      assert.ok(row.confirmed < row.checked);
      const [record] = await blocklistRecords();
      assert.equal(record.ok, false);
      assert.equal(record.label, "Unknown");
      assert.ok(record.actual.some((line) => line.includes("SBL123")));
    });

    await t.test("checks run hourly and sooner after a failure", async () => {
      checks = [];
      await checkDue(check);
      assert.deepEqual(checks, []);
      await age("15 minutes");
      await checkDue(check);
      assert.deepEqual(checks, [a]);
      checks = [];
      await checkNow(a, check);
      assert.deepEqual(checks, []);
      assert.equal(await checkNow("missing.example.org", check), false);
    });

    await t.test("recovery makes the exit usable again", async () => {
      results[a] = "clear";
      await age("2 hours");
      await checkDue(check);
      sent = [];
      for (let i = 0; i < 4; i++) await queue();
      for (let i = 0; i < 4; i++) await tick(options);
      assert.deepEqual(new Set(sent), new Set([a, b]));
    });

    await t.test("policy and never-confirmed results do not stop delivery", async () => {
      const nodes = [{ name: a, detail: { ip: ips[a] } }];
      for (const status of ["policy", "unknown"]) {
        results[a] = status;
        await q("delete from exit_blocklists");
        assert.equal((await skippedExits(nodes, check)).size, 0);
        assert.equal((await blocklistStatus()).exits[0].status, status);
      }
      // A result for an old address says nothing about a new one.
      results[a] = "listed";
      await age("2 hours");
      await checkDue(check);
      const moved = [{ name: a, detail: { ip: "192.0.2.9" } }];
      results[a] = "clear";
      assert.equal((await skippedExits(moved, check)).size, 0);
    });

    await t.test("an address refusal triggers a check at once", async () => {
      await q("delete from exit_blocklists");
      await q("delete from routing_blocks");
      results[a] = results[b] = "clear";
      await checkDue(check);
      const id = await queue("refuser.example.net");
      reply = ({ name }) => {
        results[name] = "listed";
        return {
          state: "failed",
          code: 550,
          status: "5.7.1",
          stage: "RCPT TO",
          response:
            "550 5.7.1 Mail from IP 192.0.2.1 was rejected due to listing in Spamhaus SBL",
        };
      };
      sent = [];
      checks = [];
      await tick(options);
      const [first] = sent;
      assert.deepEqual(checks, [first]);
      reply = () => ({ state: "accepted", code: 250 });
      await tick(options);
      assert.equal(sent.length, 2);
      assert.notEqual(sent[1], first);
      assert.equal((await delivery(id)).state, "accepted");
      // No recovery probe through a listed exit after the text cooldown ends.
      await q("update routing_blocks set cooldown=now()-interval '1 second'");
      sent = [];
      for (let i = 0; i < 4; i++) await queue("refuser.example.net");
      for (let i = 0; i < 4; i++) await tick(options);
      assert.ok(sent.length === 4 && !sent.includes(first));
      await q("delete from routing_blocks");
    });

    let held;
    await t.test("holds mail and alerts once when every exit is listed", async () => {
      results[a] = results[b] = "listed";
      await q("update resources set detail=detail||'{\"paused\":false}' where kind='Exit Nodes'");
      await age("2 hours");
      await checkDue(check);
      held = [await queue(), await queue("two.example")];
      sent = [];
      await tick(options);
      await tick(options);
      assert.deepEqual(sent, []);
      for (const id of held) {
        const row = await delivery(id);
        assert.equal(row.state, "queued");
        assert.equal(row.waiting_for, "Exits blocklisted");
        assert.equal(row.attempts, 0);
        assert.ok(row.next_check > new Date(Date.now() + 4 * 60000));
      }
      assert.equal((await blocklistStatus()).held, true);
      assert.equal(await events("delivery_held_blocklist"), 1);
      const { detail } = await one(
        "select detail from resources where name=$1",
        [a],
      );
      assert.equal(detail.submission, true);
    });

    await t.test("an override delivers through that exit only and ends with the listing", async () => {
      assert.equal(await setOverride("missing.example.org", true), false);
      assert.equal(await setOverride(a, true), true);
      for (const _ of held) await tick(options);
      assert.deepEqual(sent, [a, a]);
      assert.equal(await setOverride(a, false), true);
      held = [await queue()];
      await tick(options);
      assert.equal(sent.length, 2);

      await setOverride(a, true);
      results[a] = "clear";
      await age("2 hours");
      await checkDue(check);
      assert.equal(await get("BlocklistHold"), undefined);
      results[a] = "listed";
      await age("2 hours");
      await checkDue(check);
      assert.equal((await blocklistStatus()).exits[0].override, null);
      assert.equal((await blocklistStatus()).held, true);
      assert.equal(await setOverride(b, false), true);
    });

    await t.test("held mail goes out as soon as an exit is clear", async () => {
      sent = [];
      await q("update deliveries set next_check=now()+interval '1 hour' where id=$1", held);
      results[b] = "clear";
      await age("2 hours");
      await checkDue(check);
      await tick(options);
      assert.deepEqual(sent, [b]);
      assert.equal(await setOverride(b, true), false);
    });

    await t.test("a pin to a listed exit is kept only after a lost reply", async () => {
      const pin = (id, reason) =>
        q(
          "update deliveries set state='deferred',pinned_exit=$2,pinned_ip=$3,pin_reason=$4 where id=$1",
          [id, a, ips[a], reason],
        );
      sent = [];
      const grey = await queue();
      await pin(grey, "GREYLIST");
      reply = () => ({
        state: "deferred",
        code: 451,
        status: "4.7.1",
        response: "451 4.7.1 Client host greylisted",
      });
      await tick(options);
      assert.deepEqual(sent, [b]);
      assert.equal((await delivery(grey)).pinned_exit, b);
      assert.equal((await delivery(grey)).pinned_ip, ips[b]);

      const lost = await queue();
      await pin(lost, "LOST_AFTER_DATA");
      await tick(options);
      assert.deepEqual(sent, [b]);
      assert.equal((await delivery(lost)).pinned_exit, a);
      assert.equal(
        (await delivery(lost)).waiting_for,
        "Pinned exit unavailable",
      );
    });
  },
);
