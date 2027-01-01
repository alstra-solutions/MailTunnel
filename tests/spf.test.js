import test from "node:test";
import assert from "node:assert/strict";
import { planSPF, sharedValue, flattenPolicy } from "../spf.js";
const shared = "_spf.example.org",
  ips = ["8.8.8.8"];
test("one envelope policy, preserved provider and qualifiers, stable include and explicit flattened IPs", async () => {
  let get = async (name) =>
    name === shared
      ? [sharedValue(ips)]
      : ["v=spf1 ip4:9.9.9.9 ip6:2606:4700::/32 ~all"];
  let current = [
    "other TXT",
    "v=spf1 include:existing.example.org ip4:9.9.9.9 ~all",
  ];
  let result = await planSPF(current, ips, shared, get);
  assert.equal(
    result.direct,
    "v=spf1 ip4:9.9.9.9 ip6:2606:4700::/32 ip4:8.8.8.8 ~all",
  );
  assert.equal(
    result.include,
    "v=spf1 include:existing.example.org ip4:9.9.9.9 include:_spf.example.org ~all",
  );
  assert.equal(result.lookups, 1);
  assert.equal(result.ok, false);
  let published = await planSPF([result.include], ips, shared, get);
  assert.equal(published.ok, true);
  assert.equal(published.include, result.include);
  assert.equal(
    (await planSPF(["v=spf1 ip4:8.8.8.0/24 -all"], ips, shared)).ok,
    true,
  );
  assert.equal(
    (await planSPF([], ips, shared)).direct,
    "v=spf1 ip4:8.8.8.8 -all",
  );
  assert.equal(sharedValue(ips.concat(ips)), "v=spf1 ip4:8.8.8.8 -all");
});
test("no duplicate SPF, no untrusted flattening or extra lookup beyond ten", async () => {
  await assert.rejects(planSPF(["v=spf1 -all", "v=spf1 ~all"], ips, shared));
  await assert.rejects(planSPF([], [], shared));
  await assert.rejects(planSPF(["v=spf1 -ip4:8.8.8.8 ~all"], ips, shared));
  await assert.rejects(
    flattenPolicy("a.example.org", async () => [
      "v=spf1 include:a.example.org -all",
    ]),
  );
  let results = await planSPF(
    ["v=spf1 " + "mx ".repeat(10) + "-all"],
    ips,
    shared,
  );
  assert.equal(results.include, null);
  assert.equal(results.complete, false);
  await assert.rejects(
    planSPF(["v=spf1 " + "mx ".repeat(11) + "-all"], ips, shared),
  );
});
test("managed record is opt-in and refuses adoption, duplicates and aliases", async () => {
  process.env.ORIGIN ||= "https://example.org";
  let { publish, shared } = await import("../managed.js");
  let records = [],
    writes = 0;
  let request = async (url, options) => {
    assert.ok(url.startsWith("https://api.cloudflare.com/client/v4/zones/"));
    if (options.method !== "GET") {
      writes++;
      let row = JSON.parse(options.body);
      assert.equal(row.name, shared);
      records = [{ ...row, id: "fixture" }];
    }
    return { ok: true, json: async () => ({ success: true, result: records }) };
  };
  let config = {
    CF_SPF_WRITE: "true",
    CF_SPF_TOKEN: "fixture",
    CF_SPF_ZONE_ID: "a".repeat(32),
  };
  await assert.rejects(publish(sharedValue(ips), {}, request));
  await publish(sharedValue(ips), config, request);
  await publish(sharedValue(ips), config, request);
  assert.equal(writes, 1);
  assert.equal(sharedValue([]), null);
  await assert.rejects(publish(sharedValue([]), config, request));
  await assert.rejects(publish("v=spf1 -all", config, request));
  assert.equal(writes, 1);
  records.push(records[0]);
  await assert.rejects(publish(sharedValue(ips), config, request));
  records = [{ name: shared, type: "TXT", content: '"v=spf1 ~all"' }];
  await assert.rejects(publish(sharedValue(ips), config, request));
  records = [{ name: shared, type: "CNAME" }];
  await assert.rejects(publish(sharedValue(ips), config, request));
});

test("preserve dynamic provider includes, account for their lookups and recognize the shared policy", async () => {
  const record =
    "v=spf1 include:provider.example.org include:" + shared + " ~all";
  let count = 5;
  const get = async (n) =>
    n === shared
      ? [sharedValue(ips)]
      : ["v=spf1 " + "a:relay.example.org ".repeat(count) + "~all"];
  const p = await planSPF([record], ips, shared, get);
  assert.equal(p.complete, false);
  assert.equal(p.include, record);
  assert.equal(
    p.direct,
    "v=spf1 include:provider.example.org ip4:8.8.8.8 ~all",
  );
  assert.equal(p.ok, true);
  assert.equal(p.lookups + 1, 7);
  await assert.rejects(flattenPolicy("provider.example.org", get));
  count = 9;
  assert.equal((await planSPF([record], ips, shared, get)).include, null);
});
