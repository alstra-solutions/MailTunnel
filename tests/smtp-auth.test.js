import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import tls from "node:tls";

process.env.ORIGIN = "http://localhost";
process.env.SMTP_HOST = "localhost";
const { submission } = await import("../mail.js");
const { hash, pool } = await import("../db.js");

function replies(socket) {
  const reader = createInterface({ input: socket });
  const lines = reader[Symbol.asyncIterator]();
  return {
    close: () => reader.close(),
    async read(command) {
      if (command) socket.write(command + "\r\n");
      const reply = [];
      do {
        const { value } = await lines.next();
        assert.match(value, /^\d{3}[- ]/);
        reply.push(value);
      } while (/^\d{3}-/.test(reply.at(-1)));
      return reply.join("\n");
    },
  };
}

test(
  "SMTP submission offers and accepts AUTH only over TLS",
  { timeout: 10000 },
  async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "smtp-auth-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const keyPath = join(dir, "key.pem");
    const certPath = join(dir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost",
        "-keyout",
        keyPath,
        "-out",
        certPath,
      ],
      { stdio: "ignore" },
    );
    const ca = readFileSync(certPath);
    const pem = Buffer.concat([readFileSync(keyPath), ca]);
    const auth =
      "AUTH PLAIN " + Buffer.from("\0test\0password").toString("base64");
    const lookup = t.mock.method(pool, "query", async () => ({
      rows: [{ id: 1, detail: { smtpHash: hash("password") } }],
    }));

    for (const secure of [false, true]) {
      const server = submission(pem, secure);
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const options = { host: "127.0.0.1", port: server.server.address().port };
      const tlsOptions = { servername: "localhost", ca };
      let socket = secure
        ? tls.connect({ ...options, ...tlsOptions })
        : net.connect(options);
      let smtp = replies(socket);
      try {
        assert.match(await smtp.read(), /^220 /);
        if (!secure) {
          const ehlo = await smtp.read("EHLO localhost");
          assert.match(ehlo, /^250[- ]STARTTLS$/m);
          assert.doesNotMatch(ehlo, /^250[- ]AUTH\b/m);
          assert.match(await smtp.read(auth), /^538 5\.7\.11 /);
          assert.equal(lookup.mock.callCount(), 0);
          assert.match(await smtp.read("STARTTLS"), /^220 /);
          smtp.close();
          socket = tls.connect({ socket, ...tlsOptions });
          await once(socket, "secureConnect");
          smtp = replies(socket);
        }
        assert.equal(socket.authorized, true);
        const ehlo = await smtp.read("EHLO localhost");
        assert.match(ehlo, /^250[- ]AUTH PLAIN LOGIN$/m);
        assert.doesNotMatch(ehlo, /^250[- ]STARTTLS$/m);
        assert.match(await smtp.read("MAIL FROM:<check@example.org>"), /^530 /);
        assert.match(await smtp.read("RCPT TO:<check@example.net>"), /^530 /);
        assert.match(await smtp.read(auth), /^235 /);
        assert.match(await smtp.read("QUIT"), /^221 /);
      } finally {
        smtp.close();
        socket.destroy();
        await new Promise((resolve) => server.close(resolve));
      }
    }
    assert.equal(lookup.mock.callCount(), 2);
  },
);
