import { test } from "node:test";
import assert from "node:assert/strict";
import { updateManager } from "../updates.js";
test("updates are limited to the configured hook or verified paused exit, no dispatch payloads or queue writes", async () => {
  let calls = [],
    node = { verified: false, paused: true },
    inFlight = false;
  const settings = {
    db: { find: async () => node, one: async () => inFlight },
    env: { UPDATE_HOOK: "https://example.org/deploy" },
    trigger: async (url) => calls.push(url),
    dispatch: async (n, job) => {
      calls.push(job);
      return { configured: true, accepted: true };
    },
  };
  let manage = updateManager(settings);
  await assert.rejects(manage("mx.example.org", false));
  node.verified = true;
  node.paused = false;
  await assert.rejects(manage("mx.example.org", false));
  assert.deepEqual(calls, []);
  node.paused = true;
  await manage("mx.example.org", true);
  await manage("mx.example.org", false);
  assert.deepEqual(calls, [
    { checkUpdate: true },
    { checkUpdate: true },
    { update: true },
  ]);
  await assert.rejects(manage(undefined, false));
  inFlight = true;
  await assert.rejects(updateManager(settings)(undefined, false));
  inFlight = false;
  await updateManager(settings)(undefined, false);
  assert.equal(calls.pop(), settings.env.UPDATE_HOOK);
  settings.env.UPDATE_HOOK = "http://example.org";
  await assert.rejects(updateManager(settings)(undefined, false));
});
