import { test } from "node:test";
import assert from "node:assert/strict";
import { pairingLink, pairFields } from "../pairing.js";
test("pairing fragments allow only a hostname and canonical public IPv4", () => {
  assert.deepEqual(pairingLink("#pair=MX.example.org,8.8.8.8"), {
    name: "mx.example.org",
    ip: "8.8.8.8",
  });
  for (let host of [
    "-bad.example.org",
    "localhost",
    "x..com",
    "https://mx.example.org",
    "mx.example.org:443",
    "x@mx.example.org",
    "a".repeat(64) + ".org",
    "mx.example.org%00",
  ])
    assert.equal(pairingLink("#pair=" + host + ",8.8.8.8"), null);
  for (let ip of [
    "127.0.0.1",
    "127.1",
    "010.1.1.1",
    "10.10.0.1",
    "169.254.1.1",
    "::1",
    "192.168.1.1",
    "0.0.0.0",
    "198.51.100.1",
    "224.0.0.1",
    "256.1.1.1",
    "8.8.8.8&enable=true",
    "8.8.8.8,extra",
    null,
  ])
    assert.equal(pairFields("mx.example.org", ip), null);
  assert.equal(pairingLink("#pair=mx.example.org,8.8.8.8&enable=true"), null);
});
test(
  "offline provisioning verifies only a paused entry and records a single audit event",
  { skip: !process.env.TEST_PROVISION },
  async (t) => {
    const { pool, one, q, init, find } = await import("../db.js");
    assert.equal(new URL(process.env.DATABASE_URL).pathname, "/pairtest");
    t.after(() => pool.end());
    const { provision } = await import("../provision.js");
    await init();
    const name = "mx.example.org",
      ip = "8.8.8.8",
      value = "a".repeat(32) + "/" + name + "," + ip;
    const calls = [];
    const run = () =>
      provision(
        value,
        async (node, job) => {
          calls.push(job);
          return { verified: true, host: name };
        },
        async () => [ip],
      );
    await assert.rejects(run());
    await q("insert into config values('admin','{}')");
    await assert.rejects(
      provision(
        value,
        async () => ({ verified: false }),
        async () => [ip],
      ),
    );
    assert.equal(await find("Exit Nodes", name), undefined);
    assert.equal(await run(), "verified");
    assert.equal(await run(), "confirmed");
    assert.deepEqual(calls, [{ probe: true }]);
    assert.deepEqual(await find("Exit Nodes", name), {
      ip,
      paused: true,
      authorized: false,
      verified: true,
    });
    assert.equal(
      (
        await one(
          "select count(*)::int n from config where k like 'provision-%'",
        )
      ).n,
      1,
    );
    const grant = "b".repeat(32) + "/" + name + "," + ip + "/spf/example.org";
    const sign = async (node, job) => {
      assert.deepEqual(job, { probe: true });
      return { verified: true, host: name };
    };
    const dns = async (n, t) =>
      t === "PTR"
        ? [name]
        : t === "TXT"
          ? ["v=spf1 ip4:" + ip + " -all"]
          : [ip];
    await assert.rejects(provision(grant, sign, async () => [ip]));
    await assert.rejects(
      provision(grant, async () => ({ verified: false }), dns),
    );
    await assert.rejects(provision(grant.replace(ip, "8.8.4.4"), sign, dns));
    assert.equal((await find("Exit Nodes", name)).authorized, false);
    assert.equal(await provision(grant, sign, dns), "verified");
    assert.equal(await provision(grant, sign, dns), "confirmed");
    assert.deepEqual(await find("Exit Nodes", name), {
      ip,
      paused: true,
      verified: true,
      authorized: true,
    });
    assert.equal(
      (
        await one(
          "select count(*)::int n from config where k like 'provision-%'",
        )
      ).n,
      2,
    );
    await q("insert into resources(kind,name) values('Domains','example.org')");
    process.env.CF_SPF_WRITE = "true";
    process.env.CF_SPF_ZONE_ID = "a".repeat(32);
    process.env.CF_SPF_TOKEN = "fixture";
    const { shared } = await import("../managed.js");
    let row = {
      name: shared,
      type: "TXT",
      content: "v=spf1 ip4:" + ip + " -all",
    };
    let writes = 0;
    const enable = () =>
      provision(
        "c".repeat(32) + "/" + name + "," + ip + "/managed/example.org",
        sign,
        dns,
        async (url, opt) => {
          if (opt.method !== "GET") writes++;
          return {
            ok: true,
            json: async () => ({ success: true, result: [row] }),
          };
        },
      );
    await assert.rejects(enable());
    row.comment = "MailTunnel managed exit SPF";
    row.content = "v=spf1 -all";
    await assert.rejects(enable());
    assert.equal(
      await one("select v from config where k='managedSPF'"),
      undefined,
    );
    row.content = "v=spf1 ip4:" + ip + " -all";
    await enable();
    assert.equal(
      (await one("select v from config where k='managedSPF'")).v,
      true,
    );
    assert.equal(writes, 0);
    assert.equal((await find("Exit Nodes", name)).paused, true);
    await q("delete from resources where kind='Exit Nodes'");
    await assert.rejects(provision(grant, sign, dns));
    await assert.rejects(run());
    assert.equal(await find("Exit Nodes", name), undefined);
  },
);
