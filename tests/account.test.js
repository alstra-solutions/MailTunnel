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
      if (status === 204 || status >= 400) return;
      return (await r.json()).data;
    }
    await call("/v1/dedicated-ips", "POST", {}, account, 501);
    await call("/v1/dedicated-ips/1", "DELETE", {}, account, 501);
    let dom = await call(
      "/v1/domains",
      "POST",
      { type: "custom", domain_name: name + ".example.org" },
      account,
      201,
    );
    let path = "/v1/domains/" + dom.id;
    assert.equal((await call(path)).domain_name, dom.domain_name);
    let routePath = path + "/inbound-routes";
    let rule = {
      description: "Controlled receiver",
      expression_type: "catch_all",
      forward_list: ["https://example.org/inbound"],
      priority: 15,
    };
    let route = await call(routePath, "POST", rule, account, 201);
    assert.equal((await call(routePath)).items[0].id, route.id);
    let item = routePath + "/" + route.id;
    assert.equal((await call(item)).priority, 15);
    assert.equal(
      (await call(item, "PUT", { ...rule, priority: 3 })).priority,
      3,
    );
    await call(
      routePath + "/test-callback",
      "POST",
      { callback_url: "https://127.0.0.1/" },
      account,
      400,
    );
    await call(item, "DELETE", undefined, account, 204);
    let suppressed = "test@" + dom.domain_name;
    await call(
      "/v1/suppressions",
      "POST",
      { email_address: suppressed },
      account,
      201,
    );
    let suppression = await one("select id from suppressed where email=$1", [
      suppressed,
    ]);
    await call(
      "/v1/suppressions/" + suppression.id,
      "DELETE",
      undefined,
      account,
      204,
    );
    assert.equal(
      await one("select id from suppressed where email=$1", [suppressed]),
      undefined,
    );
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
    let editor = await call(
      "/v1/templates/" + template.id + "/edit",
      "POST",
      {},
    );
    assert.ok(editor.edit_url.endsWith("#edit=" + editor.session_hash));
    let edit = async (token, html) =>
      fetch(process.env.ORIGIN + "/template-session", {
        method: "POST",
        headers: {
          origin: process.env.ORIGIN,
          "content-type": "application/json",
        },
        body: JSON.stringify({ token, html }),
      });
    assert.equal((await edit("wrong", "no")).status, 403);
    assert.equal(
      (await edit(editor.session_hash, "<b>{{uppercase user}}</b>")).status,
      200,
    );
    await call("/v1/templates/" + template.id, "PATCH", {
      template_name: "Renamed",
    });
    assert.equal((await call("/v1/templates/" + template.id)).name, "Renamed");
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
    let resend = "/v1/logs/email/" + job.reference_id + "/resend";
    for (let state of [
      "unknown",
      "failed",
      "blocked",
      "bounced",
      "accepted",
      "deferred",
    ]) {
      await q("update deliveries set state=$2 where ref=$1", [
        job.reference_id,
        state,
      ]);
      await call(resend, "POST", {}, account, 422);
    }
    await q("update deliveries set state='delivered' where ref=$1", [
      job.reference_id,
    ]);
    let repeat = await call(resend, "POST", {});
    assert.notEqual(repeat.reference_id, job.reference_id);
    await call(resend, "POST", {}, account, 409);
    await call(path + "/settings", "PATCH", {
      hourly_send_limit: 3,
      monthly_send_limit: 10,
    });
    let settings = await call(path + "/settings");
    assert.equal(settings.hourly_sent, 2);
    let attempts = await Promise.all(
      [0, 1].map(() =>
        fetch(process.env.ORIGIN + send, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-api-key": api.sending_key,
          },
          body: JSON.stringify(payload),
        }),
      ),
    );
    assert.deepEqual(attempts.map((r) => r.status).sort(), [200, 429]);
    await call(path + "/settings", "PATCH", {
      hourly_send_limit: null,
      monthly_send_limit: null,
    });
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
          headers: {
            "List-Unsubscribe": "<https://example.org/leave>",
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
          },
          text: "test",
        })
      ).response,
      /Queued/,
    );
    let sent = await one(
      "select * from messages join deliveries using(ref) where sender=$1 and subject='Hello' order by created desc limit 1",
      [from],
    );
    assert.equal(
      sent.body.rawHeaders.find(([name]) => name === "List-Unsubscribe")[1],
      "<https://example.org/leave>",
    );
    let { compose } = await import("../queue.js");
    let { generateKeyPairSync } = await import("node:crypto");
    let signed = await compose(sent, {
      domainName: dom.domain_name,
      keySelector: "test",
      privateKey: generateKeyPairSync("rsa", {
        modulusLength: 2048,
      }).privateKey.export({ type: "pkcs8", format: "pem" }),
    });
    let signature = Buffer.from(signed.raw, "base64")
      .toString()
      .replace(/\r\n[ \t]+/g, "")
      .match(/^DKIM-Signature:.*$/im)[0];
    assert.match(signature, /list-unsubscribe:list-unsubscribe-post/i);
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
