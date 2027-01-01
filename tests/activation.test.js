import test from "node:test";
import assert from "node:assert/strict";
test(
  "activation is single use and refuses queued, scheduled, deferred, ambiguous and in-flight work",
  { skip: !process.env.TEST_ACTIVATION },
  async (t) => {
    const url = new URL(process.env.DATABASE_URL);
    assert.equal(url.hostname, "127.0.0.1");
    assert.equal(url.pathname, "/enabletest");
    const { pool, q, init, find, add, get, hash, random } =
      await import("../db.js");
    const { activate } = await import("../activation.js");
    t.after(() => pool.end());
    await init();
    const name = "exit.example.org",
      ip = "8.8.8.8",
      instruction = () =>
        random(16) +
        "/" +
        name +
        "," +
        ip +
        "/example.org/" +
        (Date.now() + 300000);
    await add("Exit Nodes", name, {
      ip,
      paused: true,
      verified: true,
      authorized: true,
    });
    const ok = async () => ({ dns: true });
    for (const state of [
      "queued",
      "scheduled",
      "deferred",
      "sending",
      "delayed",
      "unknown",
    ]) {
      const id = random(),
        v = instruction();
      await q("insert into deliveries(id,state,due) values($1,$2,$3)", [
        id,
        state === "scheduled" ? "queued" : state,
        new Date(Date.now() + (state === "scheduled" ? 60000 : -1000)),
      ]);
      assert.equal(await activate(v, ok), "pending");
      await q("delete from deliveries where id=$1", [id]);
      assert.equal(await activate(v, ok), "pending");
      assert.equal((await find("Exit Nodes", name)).paused, true);
    }
    assert.equal(
      await activate(instruction(), async () => ({ dns: false })),
      "checks failed",
    );
    const v = instruction();
    assert.equal(await activate(v, ok), "enabled");
    assert.equal((await find("Exit Nodes", name)).paused, false);
    await q(
      "update resources set detail=detail||'{\"paused\":true}' where name=$1",
      [name],
    );
    await activate(v, ok);
    assert.equal((await find("Exit Nodes", name)).paused, true);
    // Other exits stay untouched, whether already enabled or still paused.
    const others = { "exit2.example.org": false, "exit3.example.org": true };
    for (const [other, paused] of Object.entries(others)) {
      await add("Exit Nodes", other, {
        ip: "8.8.4.4",
        paused,
        verified: true,
        authorized: true,
      });
      const next = instruction();
      assert.equal(await activate(next, ok), "enabled");
      assert.equal(
        (await get("activation-" + hash(next.split("/")[0]))).result,
        "enabled",
      );
      assert.equal((await find("Exit Nodes", name)).paused, false);
      assert.equal((await find("Exit Nodes", other)).paused, paused);
      await q(
        "update resources set detail=detail||'{\"paused\":true}' where name=$1",
        [name],
      );
    }
  },
);
