import test from "node:test";
import assert from "node:assert/strict";
import nodemailer from "nodemailer";
test(
  "Account API key scope, templates, application constraints, log details, rotation, STARTTLS and deletion",
  { skip: !process.env.TEST_QUEUE },
  async (t) => {
    let { add, q, hash, random, pool, one } = await import("../db.js");
    t.after(() => pool.end());
    assert.equal(
      (await q("select * from resources where kind='Exit Nodes'")).length,
      0,
    );
    const account = random(),
      name = "fixture" + random(5);
    await add("Account Keys", name, { hash: hash(account) });
    async function call(
      path,
      method = "GET",
      body,
      token = account,
      status = 200,
    ) {
      let r = await fetch(process.env.ORIGIN + path, {
        method,
        headers: {
          authorization: "Bearer " + token,
          "content-type": "application/json",
        },
        body: JSON.stringify(body),
      });
      assert.equal(r.status, status, path + " " + r.status);
      if (status === 204) return;
      return (await r.json()).data;
    }
    let dom = await call(
      "/v1/domains",
      "POST",
      { type: "custom", domain_name: name + ".example.org" },
      account,
      201,
    );
    let path = "/v1/domains/" + dom.id;
    assert.equal((await call(path)).domain_name, dom.domain_name);
    let from = "alice@" + dom.domain_name;
    await add("Identities", from, {});
    await call(path + "/settings", "PATCH", { interaction_tracking: true });
    let smtp = await call(
      path + "/smtp-accounts",
      "POST",
      { alias: "alice" },
      account,
      201,
    );
    let api = await call(
      path + "/sending-keys",
      "POST",
      { name },
      account,
      201,
    );
    let template = await call(
      "/v1/templates",
      "POST",
      { name, type: "html", html: "<b>{{uppercase user}}</b>" },
      account,
      201,
    );
    let send = "/api/v2/emails/template",
      to = { address: name + "@gmail.com" },
      payload = {
        from: { address: from },
        to,
        subject: "Subject",
        template_id: template.id,
        template_data: { user: "test" },
      };
    let job = await call(send, "POST", payload, api.sending_key);
    let log = await call("/v1/logs/email/" + job.reference_id);
    assert.ok(log.raw_email.includes("TEST"));
    let view = await call("/v1/logs/email/" + job.reference_id + "/render");
    let preview = await fetch(view.url);
    assert.match(preview.headers.get("content-security-policy"), /sandbox/);
    assert.equal(await preview.text(), "<b>TEST</b>");
    let filtered = await call("/v1/logs/search", "POST", {
      filters: { reference_id: job.reference_id },
    });
    assert.equal(filtered.total, 1);
    await call(path + "/sending-keys/" + api.id + "/rotate", "POST", {});
    await call(send, "POST", payload, api.sending_key, 401);
    let app = await call(
      "/v1/applications",
      "POST",
      {
        name,
        authorized_domains: [dom.id],
        allowed_recipient_domains: ["gmail.com"],
        local_part_list: ["alice"],
      },
      account,
      201,
    );
    let job2 = await call(send, "POST", payload, app.sending_key);
    assert.ok(job2.reference_id);
    await call(
      send,
      "POST",
      { ...payload, to: { address: "fixture@outlook.com" } },
      app.sending_key,
      400,
    );
    await call("/v1/applications/" + app.id + "/rotate-secrets", "POST", {});
    await call(send, "POST", payload, app.sending_key, 401);
    let transport = nodemailer.createTransport({
      host: "127.0.0.1",
      port: Number(process.env.TEST_STARTTLS_PORT || 2587),
      secure: false,
      requireTLS: true,
      tls: { rejectUnauthorized: false },
      auth: { user: smtp.email_address, pass: smtp.password },
    });
    assert.match(
      (
        await transport.sendMail({
          from,
          to: to.address,
          subject: "Hello",
          text: "test",
        })
      ).response,
      /Queued/,
    );
    assert.ok(
      (await one("select body from messages where ref=$1", [job.reference_id]))
        .body.tracking,
    );
    await call(
      "/v1/templates/" + template.id,
      "DELETE",
      undefined,
      account,
      204,
    );
    await call("/v1/applications/" + app.id, "DELETE", undefined, account, 204);
    await call(
      path + "/smtp-accounts/" + smtp.id,
      "DELETE",
      undefined,
      account,
      204,
    );
    await call(
      path + "/sending-keys/" + api.id,
      "DELETE",
      undefined,
      account,
      204,
    );
  },
);
