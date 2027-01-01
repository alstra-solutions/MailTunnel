import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { dkimVerify } from "mailauth";
import { simpleParser } from "mailparser";

process.env.ORIGIN ||= "https://controller.example.org";
const { parseHeaders, passthrough, customHeaders } = await import("../headers.js");
const { compose, email, plainText } = await import("../queue.js");
const { domainVerified } = await import("../senders.js");
const { gate } = await import("../gate.js");

const kept = [
  "X-Report-Abuse: https://lists.example.org/abuse?id=1",
  "X-Custom_Header.v2: a  b\tc",
  "List-Unsubscribe: <https://lists.example.org/u/1>,\r\n\t<mailto:leave@lists.example.org>",
  "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
  "List-Id: News <news.example.org>",
  "List-Archive: <https://lists.example.org/>",
  "Feedback-ID: 1:2:news:example",
  "Precedence: bulk",
  "Auto-Submitted: auto-generated",
  "Organization: Example",
  "Sender: Desk <desk@example.org>",
  "Reply-To: Replies <replies@example.org>",
  'To: undisclosed-recipients:;',
  "References: <a@example.org>\r\n <b@example.org>",
  "In-Reply-To: <b@example.org>",
  "X-Encoded: =?UTF-8?Q?Caf=C3=A9?=",
  "Date: Thu, 31 Dec 2026 10:00:00 +0000",
  "X-Twice: one",
  "X-Twice: two",
];
const dropped = [
  "From: N <n@example.org>",
  "Subject: s",
  "Message-ID: <old@example.org>",
  "Bcc: secret@example.org",
  "Return-Path: <r@example.org>",
  "DKIM-Signature: v=1; d=other.example",
  "Authentication-Results: mx.example; dkim=pass",
  "Received: from a by b",
  "CFBL-Address: forged@example.org",
  "X-Maileroo-Track: no",
  "Content-Type: text/plain",
  "MIME-Version: 1.0",
];
const source = (lines) => Buffer.from(lines.join("\r\n") + "\r\n\r\nbody");

test("custom headers reach the recipient unchanged and DKIM verifies", async () => {
  const rawHeaders = passthrough(
    parseHeaders(
      source([...dropped, ...kept, "X-Utf8: Café", "List-Help: <https://e.example/é>"]),
    ),
  );
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const { raw } = await compose(
    {
      body: {
        from: { name: "Zoë", address: "n@example.org" },
        to: [],
        cc: [],
        replyTo: [],
        subject: "Grüße",
        text: "Hi",
        html: "<p>Hi</p>",
        headers: {},
        // Survives the round trip through a jsonb column.
        rawHeaders: JSON.parse(JSON.stringify(rawHeaders)),
        messageId: "<new@example.org>",
      },
    },
    {
      domainName: "example.org",
      keySelector: "mt",
      privateKey: privateKey.export({ format: "pem", type: "pkcs8" }),
    },
    { token: "a".repeat(48), contact: "abuse@bounce.example.org" },
  );
  const message = Buffer.from(raw, "base64");
  const head = message.toString().split("\r\n\r\n")[0];
  const lower = head.toLowerCase();
  for (const line of kept) {
    const [name, ...value] = line.split(": ");
    assert.ok(lower.includes(name.toLowerCase() + ": "), name);
    assert.ok(head.includes(": " + value.join(": ")), line);
  }
  assert.doesNotMatch(head, /secret@|old@|forged@|d=other|dkim=pass|X-Maileroo/i);
  assert.equal(lower.match(/^x-report-abuse:/gm).length, 1);
  for (const name of ["from", "to", "date", "reply-to", "message-id", "subject"])
    assert.equal(lower.match(new RegExp("^" + name + ":", "gm")).length, 1, name);
  assert.match(head, /^[\x00-\x7f]*$/);
  assert.doesNotMatch(head, /\[object/);
  const parsed = await simpleParser(message);
  assert.match(head, /X-Utf8: =\?UTF-8\?Q\?Caf=C3=A9\?=/i);
  assert.match(head, /List-Help: <https:\/\/e\.example\/%C3%A9>/);
  assert.equal(parsed.from.value[0].name, "Zoë");
  const { results } = await dkimVerify(message, {
    resolver: async () => [
      [
        "v=DKIM1; k=rsa; p=" +
          publicKey.export({ format: "der", type: "spki" }).toString("base64"),
      ],
    ],
  });
  assert.equal(results[0].status.result, "pass");
});

test("only protocol violations in headers are refused", () => {
  const refused = (lines, pattern) =>
    assert.throws(
      () => passthrough(parseHeaders(source(lines))),
      (error) => error.responseCode === 554 && pattern.test(error.message),
    );
  refused(["From: a@example.org", "From: b@example.org"], /more than one From/);
  refused(["Bad Name: x"], /Invalid header line: Bad Name/);
  refused(["no colon"], /Invalid header line/);
  refused([" folded"], /folded/);
  refused(["X-A: b\rBcc: c"], /control character/);
  refused(["X-A: b\0"], /control character/);
  refused(["X-A: " + "a".repeat(1100)], /998/);
  refused(Array(300).fill("X-A: " + "a".repeat(950)), /256 KB/);
  const long = passthrough(parseHeaders(source(["X-A: " + "word ".repeat(400)])));
  assert.equal(long[0][2], false);
  assert.equal(parseHeaders(Buffer.from("A: 1\nB: 2\n\nC: 3")).length, 2);
});

test("API headers follow the documented map", () => {
  assert.deepEqual(
    customHeaders(
      { "X-Report-Abuse": "a", "Feedback-ID": "{{ id }}", "X-N": 5, Bcc: "x@y.z" },
      { id: 7 },
    ),
    { "X-Report-Abuse": "a", "Feedback-ID": "7", "X-N": "5" },
  );
  for (const headers of [
    { "X A": "b" },
    { "X-A": "b\r\nBcc: c" },
    { "X-A": "a".repeat(769) },
    { ["X".repeat(129)]: "a" },
    { "X-A": {} },
  ])
    assert.throws(() => customHeaders(headers), { responseCode: 554 });
});

test("domain verification needs the exact published key and tolerates outages", async () => {
  const detail = { public: "KEY" };
  const fails = (message) => async () => {
    throw Error(message);
  };
  assert.equal(await domainVerified("d.example", detail, async () => []), false);
  assert.equal(await domainVerified("d.example", detail, fails("NXDOMAIN")), false);
  assert.equal(
    await domainVerified("d.example", detail, fails("Resolver unavailable")),
    undefined,
  );
  assert.equal(
    await domainVerified("d.example", detail, async (name) => {
      assert.equal(name, "mt._domainkey.d.example");
      return ["v=DKIM1; k=rsa; p=KEY"];
    }),
    true,
  );
  assert.equal(await domainVerified("d.example", detail, fails("NXDOMAIN")), true);
  assert.equal(
    await domainVerified("d.example", { public: "NEW" }, async () => []),
    false,
  );
});

test("valid subscriber addresses are accepted", () => {
  for (const address of ["o'brien@example.org", "a&b/c#d!@example.org"])
    assert.equal(email(address), address);
  for (const address of ["a b@example.org", "a@b@example.org", "a\r\n@example.org", "<a>@example.org"])
    assert.throws(() => email(address));
});

test("a gate admits waiting work in order and frees each place once", async () => {
  const enter = gate(2);
  const first = await enter();
  const second = await enter();
  const order = [];
  const third = enter(2).then((leave) => (order.push(3), leave));
  const fourth = enter().then((leave) => (order.push(4), leave));
  first();
  first();
  await new Promise(setImmediate);
  assert.deepEqual(order, []);
  second();
  (await third)();
  (await fourth)();
  assert.deepEqual(order, [3, 4]);
});

test("HTML-only mail gets readable text", () => {
  assert.equal(
    plainText(
      "<html><head><title>T</title><style>p{color:red}</style></head><body><p>One</p><p>Two &amp; three</p></body></html>",
    ).replace(/\s+/g, " "),
    "One Two & three",
  );
});
