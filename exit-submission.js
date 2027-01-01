import express from "express";
import ipaddr from "ipaddr.js";
import { isIP } from "node:net";
import nodemailer from "nodemailer";
import { rateLimit } from "express-rate-limit";
import { Readable } from "node:stream";
import { find, hash, host, random } from "./db.js";
import { dispatch } from "./queue.js";
import { gate } from "./gate.js";

const size = 24e6;
const maxBody = (size * 4) / 3 + 8192;
const minute = 60000;
// Small requests only need a free slot. Large ones share this many bytes.
const small = 1e6;
const mailRate = { perMinute: 600, burst: 60, maxWait: 30000 };
const temporary = { code: 451, message: "4.3.0 Submission unavailable" };
const rateReply = { code: 454, message: "4.7.0 Submission rate exceeded" };
const authReply = { code: 535, message: "5.7.8 Invalid credentials" };
const sequence = { code: 503, message: "5.5.1 Bad command sequence" };
const accepted = { code: 250, message: "Accepted" };
const tokenPattern = /^[a-f0-9]{64}$/;
const ports = [465, 587, 2525];

export async function submissionHealth(node, send = dispatch) {
  if (!node.detail.verified || !node.detail.submission)
    return { status: "Disabled", ports: [] };
  const result = await send(node, { submissionReady: true }).catch(() => null);
  if (result?.controller !== host) return { status: "Unavailable", ports: [] };
  const reachable = await Promise.all(
    ports.map(async (port) => {
      const secure = port === 465;
      if (!(secure ? result.implicit : result.starttls)) return false;
      const transport = nodemailer.createTransport({
        host: node.detail.ip,
        name: host,
        port,
        secure,
        requireTLS: !secure,
        tls: { servername: node.name, minVersion: "TLSv1.2" },
        connectionTimeout: 3500,
        greetingTimeout: 3500,
        socketTimeout: 3500,
      });
      try {
        await transport.verify();
        return true;
      } catch {
        return false;
      } finally {
        transport.close();
      }
    }),
  );
  const available = ports.filter((port, index) => reachable[index]);
  return {
    status:
      available.length === ports.length
        ? "Ready"
        : available.length
          ? "Partial"
          : "Unavailable",
    ports: available,
  };
}

function callback(invoke, defaultCode) {
  return new Promise((resolve, reject) => {
    try {
      invoke((error, value) =>
        resolve(
          error
            ? {
                code: error.responseCode || defaultCode,
                message: error.message,
              }
            : { ...accepted, value },
        ),
      );
    } catch (error) {
      reject(error);
    }
  });
}

export function exitIntake(listener, lookup = find, send = dispatch) {
  const sessions = new Map();
  const counters = new Map();
  const failures = new Map();
  const limited = new Map();
  const paces = new Map();
  const clean = setInterval(() => {
    const now = Date.now();
    for (const map of [sessions, counters, failures, limited, paces])
      for (const [key, entry] of map) if (entry.expires <= now) map.delete(key);
  }, minute).unref();

  function count(map, key, span, limit) {
    const now = Date.now();
    let entry = map.get(key);
    if (!entry || entry.expires <= now) {
      if (map.size >= 20000) return false;
      entry = { count: 0, expires: now + span };
      map.set(key, entry);
    }
    return ++entry.count <= limit;
  }
  // Spread bursts out instead of refusing them.
  async function pace(key) {
    const now = Date.now();
    const gap = minute / mailRate.perMinute;
    const last = paces.get(key)?.at || 0;
    const at = Math.max(last, now - mailRate.burst * gap) + gap;
    if (at - now > mailRate.maxWait) return false;
    paces.set(key, { at, expires: at + minute });
    if (at > now) await new Promise((resolve) => setTimeout(resolve, at - now));
    return true;
  }
  function locked(key) {
    const entry = failures.get(key);
    return entry?.expires > Date.now() && entry.count >= 5;
  }
  function rate(exit) {
    count(limited, exit, minute, Infinity);
    return rateReply;
  }
  const status = (exit) => {
    const entry = limited.get(exit);
    return entry?.expires > Date.now() ? entry.count : 0;
  };
  async function receive(body, digest) {
    if (
      !body ||
      typeof body.exit !== "string" ||
      typeof body.nonce !== "string" ||
      !tokenPattern.test(body.nonce) ||
      typeof body.ip !== "string" ||
      !isIP(body.ip) ||
      !["auth", "mail", "rcpt", "data", "close"].includes(body.command)
    )
      return temporary;
    const detail = await lookup("Exit Nodes", body.exit);
    if (!detail?.verified || detail.submission !== true) return temporary;
    const proof = await send(
      { name: body.exit, detail },
      { confirmSubmission: digest },
    );
    if (!proof?.confirmed) return temporary;
    const smtp = listener();
    if (!smtp) return temporary;
    const peer = ipaddr.process(body.ip);
    const ip = peer.toString();
    const rateIp =
      peer.kind() === "ipv6" ? peer.parts.slice(0, 4).join(":") : ip;
    // Authenticated commands are limited per credential below.
    const entry = sessions.get(body.token);
    if (!entry && !count(counters, "command:" + rateIp, minute, 300))
      return rate(body.exit);
    if (body.command === "auth") {
      if (
        typeof body.username !== "string" ||
        body.username.length > 253 ||
        typeof body.password !== "string" ||
        body.password.length > 1024
      )
        return authReply;
      const userKey = "auth-user:" + body.username.toLowerCase();
      const ipKey = "auth-ip:" + rateIp;
      if (
        locked(userKey) ||
        locked(ipKey) ||
        !count(counters, ipKey, minute, 120) ||
        !count(counters, userKey, minute, 120)
      )
        return rate(body.exit);
      if (sessions.size >= 2048) return temporary;
      const session = {
        secure: true,
        remoteAddress: ip,
        submissionExit: body.exit,
      };
      const result = await callback(
        (cb) => smtp.onAuth(body, session, cb),
        535,
      );
      if (result.code !== 250) {
        if (result.code >= 400 && result.code < 500) return result;
        count(failures, ipKey, 10 * minute, Infinity);
        count(failures, userKey, 10 * minute, Infinity);
        return authReply;
      }
      session.user = result.value.user;
      const token = random();
      sessions.set(token, { session, expires: Date.now() + 30 * minute });
      return { ...accepted, token };
    }

    if (typeof body.token !== "string" || !tokenPattern.test(body.token))
      return { code: 530, message: "5.7.0 Authentication required" };
    if (
      !entry ||
      entry.expires <= Date.now() ||
      entry.busy ||
      entry.session.submissionExit !== body.exit ||
      entry.session.remoteAddress !== ip
    )
      return temporary;
    if (body.command === "close") {
      sessions.delete(body.token);
      return accepted;
    }
    const { session } = entry;
    if (!count(counters, "credential:" + session.user, minute, 12000))
      return rate(body.exit);
    entry.expires = Date.now() + 30 * minute;
    if (
      body.command !== "data" &&
      (typeof body.address?.address !== "string" ||
        body.address.address.length > 254)
    )
      return { code: 553, message: "5.1.3 Invalid address" };
    entry.busy = true;
    try {
      if (body.command === "mail") {
        if (!(await pace(session.user))) return rate(body.exit);
        session.envelope = { rcptTo: [] };
        const result = await callback(
          (cb) => smtp.onMailFrom(body.address, session, cb),
          550,
        );
        if (result.code === 250) session.envelope.mailFrom = body.address;
        return result;
      }
      if (!session.envelope?.mailFrom) return sequence;
      if (body.command === "rcpt") {
        const recipients = session.envelope.rcptTo;
        const index = recipients.findIndex(
          (item) =>
            item.address.toLowerCase() === body.address.address.toLowerCase(),
        );
        if (index < 0 && recipients.length >= 500)
          return { code: 452, message: "4.5.3 Recipient limit reached" };
        const result = await callback(
          (cb) => smtp.onRcptTo(body.address, session, cb),
          550,
        );
        if (result.code === 250)
          recipients[index < 0 ? recipients.length : index] = body.address;
        return result;
      }
      if (!session.envelope.rcptTo.length) return sequence;
      try {
        if (
          typeof body.source !== "string" ||
          body.source.length > (size * 4) / 3
        )
          return { code: 552, message: "5.3.4 Message too large" };
        const stream = Readable.from([Buffer.from(body.source, "base64")]);
        const result = await callback(
          (cb) => smtp.onData(stream, session, cb),
          451,
        );
        return result.code === 250
          ? { code: 250, message: result.value }
          : result;
      } finally {
        session.envelope = undefined;
      }
    } finally {
      entry.busy = false;
    }
  }
  return { receive, status, close: () => clearInterval(clean) };
}

export function exitSubmissionRoute(app, intake) {
  let active = 0;
  const large = gate(maxBody * 3);
  const raw = express.raw({
    type: "application/json",
    limit: maxBody,
    inflate: false,
  });
  app.post(
    "/exit-submission",
    rateLimit({ windowMs: minute, limit: 24000 }),
    async (req, res) => {
      const length = Number(req.get("content-length"));
      if (
        active >= 128 ||
        !req.is("application/json") ||
        !Number.isInteger(length) ||
        length <= 0 ||
        length > maxBody
      )
        return res.sendStatus(503);
      active++;
      const leave = length > small ? await large(length) : () => {};
      let processing = false;
      const release = () => {
        active--;
        leave();
      };
      if (res.destroyed) return release();
      const disconnected = () => {
        if (!processing) release();
      };
      res.once("close", disconnected);
      raw(req, res, async (error) => {
        if (res.destroyed) return;
        if (error) return res.sendStatus(503);
        processing = true;
        try {
          const reply = await intake.receive(
            JSON.parse(req.body),
            hash(req.body),
          );
          res.json(reply);
        } catch {
          res.sendStatus(503);
        } finally {
          res.off("close", disconnected);
          release();
        }
      });
    },
  );
}
