import test from "node:test";
import assert from "node:assert/strict";
import { checkAddress, interpret, removal } from "../spamhaus.js";

const control = ["127.0.0.2", "127.0.0.4", "127.0.0.10"];
const missing = () => Object.assign(Error(), { code: "ENOTFOUND" });

// Answers by reversed address, like the real zone. A missing entry is NXDOMAIN.
function zone(answers, asked = []) {
  return {
    asked,
    connect: async (name) => async (owner, type) => {
      assert.ok(owner.endsWith("." + name));
      asked.push(owner + " " + type);
      const ip = owner.split(".").slice(0, 4).reverse().join(".");
      const value = answers[type === "TXT" ? ip + " TXT" : ip];
      if (value instanceof Error) throw value;
      if (!value) throw missing();
      return value;
    },
  };
}

for (const [codes, status, lists] of [
  [["127.0.0.2"], "listed", ["SBL"]],
  [["127.0.0.3"], "listed", ["CSS"]],
  [["127.0.0.4"], "listed", ["XBL"]],
  [["127.0.0.2", "127.0.0.9"], "listed", ["SBL", "DROP"]],
  [["127.0.0.30"], "listed", ["BCL"]],
  [["127.0.0.10"], "policy", ["PBL"]],
  [["127.0.0.11"], "policy", ["PBL"]],
  [["127.0.0.4", "127.0.0.11"], "listed", ["XBL", "PBL"]],
  [["127.255.255.250"], "unknown", []],
  [["127.255.255.251"], "unknown", []],
  [["127.255.255.252"], "unknown", []],
  [["127.255.255.254"], "unknown", []],
  [["127.255.255.255"], "unknown", []],
  [["127.255.255.1"], "unknown", []],
  [["127.0.0.2", "127.255.255.254"], "unknown", []],
  [["127.0.0.77"], "unknown", []],
  [["203.0.113.5"], "unknown", []],
  [[], "unknown", []],
])
  test("return code " + (codes.join(" + ") || "none"), () => {
    const result = interpret(codes);
    assert.equal(result.status, status);
    assert.deepEqual(result.lists, lists);
    assert.equal(!!result.error, status === "unknown");
  });

test("a listing carries its reference and a missing name is clear", async () => {
  const answers = {
    "127.0.0.2": control,
    "192.0.2.7": ["127.0.0.2"],
    "192.0.2.7 TXT": [
      ["Listed by SBL, see https://check.spamhaus.org/", "sbl/query/SBL123"],
      ["See https://evil.example/SBL"],
    ],
  };
  const { connect } = zone(answers);
  assert.deepEqual(await checkAddress("192.0.2.7", { connect }), {
    status: "listed",
    lists: ["SBL"],
    references: [
      {
        reference: "SBL123",
        url: "https://check.spamhaus.org/sbl/query/SBL123",
      },
    ],
  });
  assert.equal((await checkAddress("192.0.2.8", { connect })).status, "clear");
  delete answers["192.0.2.7 TXT"];
  assert.equal((await checkAddress("192.0.2.7", { connect })).status, "listed");
});

test("failures and untrustworthy answers are unknown, never clear or listed", async () => {
  const fail = (code) => Object.assign(Error(), { code });
  for (const answers of [
    // Nothing proves that the list answers this host.
    {},
    { "127.0.0.2": ["127.255.255.254"] },
    { "127.0.0.2": ["127.0.0.10"] },
    { "127.0.0.2": fail("ETIMEOUT") },
    { "127.0.0.2": control, "192.0.2.7": fail("ESERVFAIL") },
    { "127.0.0.2": control, "192.0.2.7": fail("ENODATA") },
    { "127.0.0.2": control, "192.0.2.7": ["127.255.255.254"] },
    // A resolver that answers every name.
    { "127.0.0.2": control, "127.0.0.1": control, "192.0.2.7": control },
  ]) {
    const result = await checkAddress("192.0.2.7", zone(answers));
    assert.equal(result.status, "unknown", JSON.stringify(answers));
    assert.ok(result.error);
  }
  const offline = async () => {
    throw Error();
  };
  assert.equal(
    (await checkAddress("192.0.2.7", { connect: offline })).status,
    "unknown",
  );
});

test("an administrator key selects the key service and is not in the result", async () => {
  const key = "a".repeat(26);
  const { connect, asked } = zone({
    "127.0.0.2": control,
    "192.0.2.7": ["127.0.0.3"],
  });
  const result = await checkAddress("192.0.2.7", { key, connect });
  assert.equal(result.status, "listed");
  assert.ok(
    asked.every((name) => name.includes("." + key + ".zen.dq.spamhaus.net ")),
  );
  assert.ok(!JSON.stringify(result).includes(key));
});

test("removal advice names who can act for each list", () => {
  assert.match(removal(["SBL", "DROP"]).join(), /Only the internet provider/);
  assert.match(removal(["CSS"]).join(), /three days/);
  assert.equal(removal(["SBL", "CSS", "XBL", "PBL"]).length, 4);
  assert.deepEqual(removal([]), []);
});
