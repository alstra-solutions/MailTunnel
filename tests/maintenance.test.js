import test from "node:test";
import assert from "node:assert/strict";
process.env.ORIGIN = "https://controller.example.org";
process.env.MAINTENANCE_UNTIL_MS = String(Date.now() + 60000);
const { deadline, holding, windowStatus } = await import("../maintenance.js");
const { enqueue, tick } = await import("../queue.js");
const { submissionError } = await import("../retry.js");
test("bounded maintenance rejects new work temporarily and cannot extend on restart", async () => {
  assert.ok(holding());
  assert.equal(deadline(windowStatus().until, windowStatus().until + 1), 0);
  assert.equal(deadline(600001, 0), 0);
  assert.equal(deadline("bad"), 0);
  assert.equal(deadline(500, 0), 500);
  await assert.rejects(
    enqueue([]),
    (e) => e.status === 503 && submissionError(e).responseCode === 451,
  );
  await tick({ send: () => assert.fail() });
});
