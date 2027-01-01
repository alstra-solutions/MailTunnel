import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createServer } from "node:http";
import express from "express";

process.env.ORIGIN ||= "http://localhost";
const { exitIntake, exitSubmissionRoute } =
  await import("../exit-submission.js");

test("signed exit intake enforces authorization, relay sequencing and brute-force limits", async (t) => {
  let enabled = false;
  let proof = true;
  let calls = 0;
  const intake = exitIntake(
    () => ({
      onAuth({ username, password }, session, cb) {
        calls++;
        if (password !== "valid") return cb(Error("Invalid credentials"));
        assert.equal(session.secure, true);
        cb(null, { user: username });
      },
      onMailFrom(address, session, cb) {
        cb();
      },
      onRcptTo(address, session, cb) {
        cb(
          Object.assign(Error("5.7.1 Recipient refused"), {
            responseCode: 550,
          }),
        );
      },
    }),
    async () => ({ verified: true, submission: enabled }),
    async () => ({ confirmed: proof }),
  );
  t.after(intake.close);
  const app = express();
  exitSubmissionRoute(app, intake);
  const server = createServer(app);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const endpoint =
    "http://127.0.0.1:" + server.address().port + "/exit-submission";
  const send = async (fields) => {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        exit: "exit.example.net",
        nonce: "f".repeat(64),
        ip: "192.0.2.1",
        command: "auth",
        username: "fixture",
        password: "valid",
        ...fields,
      }),
    });
    assert.equal(res.status, 200);
    return await res.json();
  };
  assert.equal((await send({})).code, 451);
  enabled = true;
  proof = false;
  assert.equal((await send({})).code, 451);
  assert.equal(calls, 0);
  proof = true;
  assert.equal((await send({ command: "data" })).code, 530);
  const { token } = await send({});
  assert.match(token, /^[a-f0-9]{64}$/);
  const address = { address: "test@example.net" };
  assert.equal((await send({ command: "rcpt", token, address })).code, 503);
  assert.equal(
    (await send({ command: "mail", token, address, ip: "192.0.2.2" })).code,
    451,
  );
  assert.equal((await send({ command: "mail", token, address })).code, 250);
  assert.deepEqual(await send({ command: "rcpt", token, address }), {
    code: 550,
    message: "5.7.1 Recipient refused",
  });
  for (let attempt = 0; attempt < 5; attempt++)
    assert.equal((await send({ password: "wrong" })).code, 535);
  assert.equal((await send({ ip: "192.0.2.2" })).code, 454);
  assert.equal((await send({ username: "other" })).code, 454);
  assert.equal(intake.status("exit.example.net"), 2);
  assert.equal(calls, 6);
  enabled = false;
  assert.equal((await send({ command: "mail", token, address })).code, 451);
});
