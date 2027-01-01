import test from "node:test";
import assert from "node:assert/strict";

test(
  "the operator pause changes one exit's delivery once and is audited",
  { skip: !process.env.TEST_PAUSE },
  async (t) => {
    process.env.ORIGIN ||= "https://controller.example.org";
    const url = new URL(process.env.DATABASE_URL);
    assert.equal(url.hostname, "127.0.0.1");
    assert.equal(url.pathname, "/pausetest");
    const { add, find, init, pool, q } = await import("../db.js");
    const { pause } = await import("../pause.js");
    t.after(() => pool.end());
    await init();
    const detail = {
      paused: false,
      verified: true,
      authorized: true,
      submission: true,
    };
    await add("Exit Nodes", "a.example.org", { ...detail, ip: "8.8.8.8" });
    await add("Exit Nodes", "b.example.org", { ...detail, ip: "8.8.4.4" });
    const id = (digit) => digit.repeat(32);
    for (const value of [
      "",
      "short/a.example.org,8.8.8.8",
      id("1") + "/a.example.org,8.8.4.4",
      id("1") + "/missing.example.org,8.8.8.8",
      id("1") + "/a.example.org,8.8.8.8/extra",
    ])
      await assert.rejects(pause(value));
    assert.equal((await find("Exit Nodes", "a.example.org")).paused, false);

    const audit = await pause(id("1") + "/a.example.org,8.8.8.8");
    assert.equal(audit.result, "paused");
    assert.deepEqual(audit.before, { paused: false });
    assert.deepEqual(await find("Exit Nodes", "a.example.org"), {
      ...detail,
      ip: "8.8.8.8",
      paused: true,
    });
    assert.deepEqual(await find("Exit Nodes", "b.example.org"), {
      ...detail,
      ip: "8.8.4.4",
    });
    await assert.rejects(pause(id("1") + "/b.example.org,8.8.4.4"));
    assert.equal((await find("Exit Nodes", "b.example.org")).paused, false);
    assert.equal(
      (await pause(id("2") + "/a.example.org,8.8.8.8")).result,
      "already paused",
    );
    assert.equal(
      (await q("select 1 from config where k like 'pause-%'")).length,
      2,
    );
  },
);
