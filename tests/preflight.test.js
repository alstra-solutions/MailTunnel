import test from "node:test";
import assert from "node:assert/strict";
process.env.ORIGIN = "https://controller.example.org";
for (const key of ["BOUNCE_MODE", "BOUNCE_EXITS", "BOUNCE_DOMAIN"])
  delete process.env[key];
const { pool } = await import("../db.js");
const { preflight } = await import("../activation.js");
const { checkListener } = await import("../bounce.js");
const sender = "example.org",
  bounce = "bounce.example.org",
  shared = "_spf.controller.example.org";

// Offline fixture: canned database rows, resolver answers and exit replies.
function fixture(t, count) {
  const exits = Array.from({ length: count }, (_, i) => ({
    name: `exit${i + 1}.example.net`,
    detail: {
      ip: "8.8.8." + (i + 1),
      verified: true,
      authorized: true,
      paused: i === 0,
    },
  }));
  const rows = {
    "Exit Nodes": exits,
    Domains: [{ name: sender, detail: { public: "KEY" } }],
    Identities: [{ name: "news@" + sender, detail: {} }],
  };
  t.mock.method(pool, "query", async (sql, [key, name] = []) => {
    if (sql.startsWith("select v from config"))
      return { rows: key === "admin" ? [{ v: {} }] : [] };
    assert.match(sql, /^select (name,)?detail from resources/);
    return {
      rows: rows[key].filter((r) => name === undefined || r.name === name),
    };
  });
  const policy =
    "v=spf1 " + exits.map((e) => "ip4:" + e.detail.ip).join(" ") + " -all";
  const dns = {
    [shared + " TXT"]: [policy],
    [sender + " TXT"]: ["v=spf1 include:" + shared + " ~all"],
    [bounce + " TXT"]: ["v=spf1 include:" + shared + " -all"],
    [bounce + " MX"]: exits.map((e) => ({ preference: 10, exchange: e.name })),
    ["mt._domainkey." + sender + " TXT"]: ["v=DKIM1; k=rsa; p=KEY"],
    ["_dmarc." + sender + " TXT"]: ["v=DMARC1; p=none"],
  };
  for (const { name, detail } of exits) {
    dns[name + " A"] = [detail.ip];
    dns[name + " TXT"] = ["v=spf1 ip4:" + detail.ip + " -all"];
    dns[detail.ip.split(".").reverse().join(".") + ".in-addr.arpa PTR"] = [
      name,
    ];
  }
  const unsigned = new Set(),
    plaintext = new Set(),
    probed = [];
  const send = async (node, job) => {
    if (job.probe) return { verified: true, host: node.name };
    assert.deepEqual(job, { bounceReady: true });
    return { ready: !unsigned.has(node.name) };
  };
  const probe = async (node, dispatch) => {
    probed.push(node.name);
    // The real check stops before opening SMTP when the signed probe fails.
    if ((await dispatch(node, { bounceReady: true })).ready !== true)
      return checkListener(node, dispatch);
    return {
      signed: true,
      starttls: plaintext.has(node.name) ? "ETLS" : "verified",
    };
  };
  const resolve = async (name, type) => dns[name + " " + type] || [];
  const listing = { status: "clear" };
  const run = () =>
    preflight(exits[0], sender, {
      send,
      probe,
      resolve,
      listing: async () => listing,
    });
  return { listing, exits, dns, unsigned, plaintext, probed, run };
}
const passes = (checks) =>
  checks.failed.length === 0 &&
  Object.entries(checks).every(([k, v]) => k === "failed" || v === true);

for (const count of [1, 2, 3])
  test(`preflight accepts ${count} ready bounce receiver(s)`, async (t) => {
    const f = fixture(t, count);
    const checks = await f.run();
    assert.ok(passes(checks), JSON.stringify(checks));
    assert.deepEqual(
      f.probed,
      f.exits.map((e) => e.name),
    );
  });

for (const count of [1, 2, 3])
  test(`preflight refuses when any of ${count} receiver(s) is not ready`, async (t) => {
    const f = fixture(t, count);
    const records = f.dns[bounce + " MX"];
    for (const { name } of f.exits) {
      f.dns[bounce + " MX"] = records.filter((r) => r.exchange !== name);
      let checks = await f.run();
      assert.equal(checks.dns, false);
      assert.ok(checks.failed.includes("Bounce receiver MX"));
      f.dns[bounce + " MX"] = records;
      for (const broken of [f.unsigned, f.plaintext]) {
        broken.add(name);
        checks = await f.run();
        assert.equal(checks.listener, false);
        assert.deepEqual(checks.failed, ["Listener " + name]);
        broken.clear();
      }
    }
    assert.ok(passes(await f.run()));
  });

test("preflight refuses an unknown MX host and an exit outside the receiver pool", async (t) => {
  const f = fixture(t, 2);
  f.dns[bounce + " MX"].push({ preference: 10, exchange: "other.example.net" });
  assert.equal((await f.run()).dns, false);
  f.dns[bounce + " MX"].pop();
  f.exits[0].detail.verified = false;
  assert.equal((await f.run()).listener, false);
});

test("preflight needs a confirmed answer that the exit is not blocklisted", async (t) => {
  const f = fixture(t, 1);
  for (const [status, ok] of [
    ["clear", true],
    ["policy", true],
    ["listed", false],
    ["unknown", false],
  ]) {
    f.listing.status = status;
    assert.equal(passes(await f.run()), ok, status);
  }
});
