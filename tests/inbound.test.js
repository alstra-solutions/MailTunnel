import assert from "node:assert/strict";
import test from "node:test";
process.env.ORIGIN ||= "https://example.org";
const { matching, validateRoute } = await import("../inbound.js");
test("prefiltered inbound callbacks preserve priority and stop at the first terminal match", async () => {
  let common = {
    description: "Support",
    forward_list: ["https://example.org/receive"],
    priority: 1,
  };
  let rules = await Promise.all(
    [
      {
        expression_type: "match_header",
        header_name: "X-Source",
        header_content: "fixture",
      },
      {
        expression_type: "match_recipient",
        recipient: "a@example.org",
        stop: true,
      },
      { expression_type: "catch_all" },
    ].map((data) =>
      validateRoute({ ...common, ...data }, "example.org", async () => {}),
    ),
  );
  assert.deepEqual(
    matching(rules, "a@example.org", [
      { key: "x-source", line: "X-Source: fixture" },
    ]),
    rules.slice(0, 2),
  );
  assert.deepEqual(matching(rules, "b@example.org", []), [rules[2]]);
  for (let invalid of [
    { regex_enabled: true },
    { require_dkim: true },
    { forward_list: ["http://example.org"] },
    { forward_list: ["user@example.org"] },
    { expression_type: "match_recipient", recipient: "a@other.example" },
  ])
    await assert.rejects(
      validateRoute(
        { ...common, expression_type: "catch_all", ...invalid },
        "example.org",
      ),
    );
});
