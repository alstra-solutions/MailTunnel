import test from "node:test";
import assert from "node:assert/strict";
import nodemailer from "nodemailer";
import { mx } from "../dns.js";
test("null MX, private MX and NXDOMAIN fail closed", async () => {
  for (let result of [
    [{ exchange: "." }],
    [{ exchange: "mx.example.org" }],
    [],
  ])
    await assert.rejects(
      mx("example.org", async (n, type) =>
        type === "MX" ? result : ["192.168.0.1"],
      ),
    );
  await assert.rejects(
    mx("example.org", async () => {
      throw Error("NXDOMAIN");
    }),
  );
});
test(
  "Maileroo v2 and authenticated implicit TLS submission into isolated queue",
  { skip: !process.env.TEST_QUEUE },
  async (t) => {
    let { add, one, q, hash, random, pool } = await import("../db.js");
    let { compose, outcome } = await import("../queue.js");
    let { dsn } = await import("../mail.js");
    t.after(() => pool.end());
    assert.equal(
      (await q("select * from resources where kind='Exit Nodes'")).length,
      0,
    );
    let key = random(),
      name = random(8),
      from = name + "@example.org";
    await q(
      "insert into resources values('Domains','example.org','{}') on conflict do nothing",
    );
    await add("Identities", from, {});
    for (let kind of ["API Keys", "SMTP"])
      await add(kind, name, { hash: hash(key) });
    let path = process.env.ORIGIN + "/api/v2/emails";
    let post = (body, extra = "", token = key) =>
      fetch(path + extra, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Api-Key": token },
        body: JSON.stringify(body),
      });
    let to = { address: name + "@gmail.com" };
    let m = {
      from: { address: from },
      to,
      subject: "Hello",
      plain: "hi",
      html: '<a href="https://example.org">Hi</a>',
      tracking: true,
      cc: { address: "cc" + to.address },
      bcc: { address: "bcc" + to.address },
      attachments: [{ file_name: "hello.txt", content: "SGk=" }],
    };
    assert.equal((await post(m, "", "invalid")).status, 401);
    let r = await (await post(m)).json();
    assert.equal(r.success, true);
    let ref = r.data.reference_id;
    assert.match(ref, /^[a-f0-9]{24}$/);
    let rows = await q(
      "select * from deliveries join messages using(ref) where ref=$1",
      [ref],
    );
    assert.equal(rows.length, 3);
    let { raw, links } = await compose(rows[0]);
    assert.equal(links.length, 1);
    assert.doesNotMatch(Buffer.from(raw, "base64").toString(), /^bcc:/im);
    for (const [attempts, expected] of [
      [1, "deferred"],
      [43, "expired"],
    ]) {
      await q("update deliveries set state='sending',attempts=$2 where id=$1", [
        rows[1].id,
        attempts,
      ]);
      await outcome(
        rows[1].id,
        { state: "deferred", code: 451 },
        "mx.example.org",
      );
      let check = await one(
        "select state,extract(epoch from (due-now())) seconds from deliveries where id=$1",
        [rows[1].id],
      );
      assert.equal(check.state, expected);
      if (attempts === 1)
        assert.ok(check.seconds > 1790 && check.seconds <= 1800);
    }
    let id = rows[0].id;
    await q("update deliveries set state='sending',attempts=1 where id=$1", [
      id,
    ]);
    await outcome(id, { state: "accepted", code: 250 }, "mx.example.org");
    let mailbox = "postmaster@example.org";
    await dsn(
      Buffer.from(
        [
          "To: postmaster+" + id.slice(0, 24) + "@example.org",
          "MIME-Version: 1.0",
          "Content-Type: multipart/report; report-type=delivery-status; boundary=sep",
          "",
          "--sep",
          "Content-Type: text/plain",
          "",
          "Failure",
          "--sep",
          "Content-Type: message/delivery-status",
          "",
          "Reporting-MTA: dns; mx.example.org",
          "",
          "Final-Recipient: rfc822; " + rows[0].recipient,
          "Action: failed",
          "Status: 5.1.1",
          "",
          "--sep--",
          "",
        ].join("\r\n"),
      ),
      mailbox,
    );
    assert.equal(
      await one("select * from suppressed where email=$1", [rows[0].recipient]),
      undefined,
    );
    assert.equal(
      (await one("select state from deliveries where id=$1", [id])).state,
      "accepted",
    );
    let bulk = await (
      await post(
        {
          ...m,
          messages: [{}, {}],
          scheduled_at: new Date(Date.now() + 360000).toISOString(),
        },
        "/bulk",
      )
    ).json();
    assert.equal(bulk.data.reference_ids.length, 2);
    let headers = { authorization: "Bearer " + key };
    assert.equal(
      (await (await fetch(path + "/scheduled", { headers })).json()).data
        .results.length,
      2,
    );
    assert.equal(
      (
        await fetch(path + "/scheduled/" + bulk.data.reference_ids[0], {
          headers,
          method: "DELETE",
        })
      ).status,
      200,
    );
    const acct = random();
    await add("Account Keys", name, { hash: hash(acct) });
    let endpoint = process.env.ORIGIN + "/v1/";
    assert.equal((await fetch(endpoint + "domains", { headers })).status, 401);
    for (let route of [
      "domains",
      "suppressions",
      "statistics/summary",
      "logs/search",
    ]) {
      let response = await fetch(endpoint + route, {
        method: route === "logs/search" ? "POST" : "GET",
        headers: { authorization: "Bearer " + acct },
      });
      assert.equal(response.status, 200);
      assert.ok((await response.json()).data);
    }
    let smtp = nodemailer.createTransport({
      host: "127.0.0.1",
      port: Number(process.env.TEST_SMTP_PORT || 2466),
      secure: true,
      tls: { rejectUnauthorized: false },
      auth: { user: name, pass: key },
    });
    let info = await smtp.sendMail({
      from,
      to: to.address,
      subject: "test",
      text: "hello",
    });
    assert.match(info.response, /Queued/);
    assert.ok(
      await one("select 1 from messages where owner=$1", ["smtp:" + name]),
    );
  },
);
