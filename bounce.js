import { abuseMail } from "./complaints.js";
import { authenticatedReport, recordReport } from "./report-trust.js";
import nodemailer from "nodemailer";
import { domain } from "./dns.js";
import { env, find, one, hash, random, list, host } from "./db.js";
import { simpleParser } from "mailparser";
import express from "express";
import { rateLimit } from "express-rate-limit";

export function config(settings = env) {
  const mode = settings.BOUNCE_MODE || "aligned";
  if (mode === "mailbox") return null;
  if (!["aligned", "shared"].includes(mode)) throw Error("Invalid bounce mode");
  const exits = settings.BOUNCE_EXITS
    ? settings.BOUNCE_EXITS.split(",").map(domain)
    : [];
  const shared = mode === "shared" ? domain(settings.BOUNCE_DOMAIN) : null;
  if (exits.includes(shared)) throw Error("Bounce domain must be distinct");
  return { mode, exits, shared };
}
export function bounceDomain(sender, cfg) {
  const target = domain(cfg.shared || "bounce." + sender);
  if (cfg.exits.includes(target) || target.length > 190)
    throw Error("Invalid bounce domain");
  return target;
}
export function returnPath(sender, cfg) {
  const address = "b-" + random(24) + "@" + bounceDomain(sender, cfg);
  return { address, digest: hash(address) };
}
async function parseReport(source, recipient, address, get) {
  if (typeof source !== "string" || source.length > 699052) return;
  const raw = Buffer.from(source, "base64");
  if (!raw.length || raw.length > 524288 || raw.toString("base64") !== source)
    return;
  let mail;
  try {
    mail = await simpleParser(raw, {
      keepDeliveryStatus: true,
      skipHtmlToText: true,
      skipTextToHtml: true,
      skipImageLinks: true,
    });
  } catch {
    return;
  }
  const type = mail.headers.get("content-type");
  if (
    type?.value !== "multipart/report" ||
    type.params?.["report-type"] !== "delivery-status"
  )
    return;
  const parts = mail.attachments.filter(
    (a) => a.contentType === "message/delivery-status",
  );
  if (parts.length !== 1) return;
  const matches = [];
  for (const part of parts[0].content.toString().split(/\r?\n\r?\n/)) {
    const field = (key) => {
      const m = [
        ...part.matchAll(new RegExp("^" + key + ":[ \\t]*(.+)$", "gim")),
      ];
      return m.length === 1 ? m[0][1].trim().toLowerCase() : "";
    };
    const action = field("Action"),
      status = field("Status");
    if (
      field("Final-Recipient").match(/^rfc822;[ \t]*(\S+)$/)?.[1] !== recipient
    )
      continue;
    if (
      !/^[245]\.\d{1,3}\.\d{1,3}$/.test(status) ||
      !Object.hasOwn({ failed: 5, delayed: 4, delivered: 2 }, action) ||
      { failed: 5, delayed: 4, delivered: 2 }[action] !== Number(status[0])
    )
      return;
    matches.push({ action, status });
  }
  if (matches.length === 1)
    return {
      ...matches[0],
      trusted: await authenticatedReport(raw, mail, address, recipient, get),
    };
}
export async function receive(body, cfg, dispatch, get) {
  const abuse =
    typeof body.address === "string" &&
    /^abuse@[a-z0-9.-]{1,190}$/.test(body.address);
  if (
    !cfg ||
    typeof body.exit !== "string" ||
    (cfg.exits.length && !cfg.exits.includes(body.exit)) ||
    typeof body.nonce !== "string" ||
    !/^[a-f0-9]{64}$/.test(body.nonce) ||
    typeof body.address !== "string" ||
    (!abuse && !/^b-[0-9a-f]{48}@[a-z0-9.-]{1,190}$/.test(body.address))
  )
    return 422;
  const node = await find("Exit Nodes", body.exit);
  if (!node?.verified) return 503;
  if (abuse) {
    const zone = body.address.split("@")[1];
    if (
      cfg.shared
        ? zone !== cfg.shared
        : !zone.startsWith("bounce.") || !(await find("Domains", zone.slice(7)))
    )
      return 422;
    const proof = await dispatch(
      { name: body.exit, detail: node },
      { confirmBounce: hash(JSON.stringify(body)) },
    );
    if (proof?.confirmed !== true) return 503;
    return body.source === undefined ? 204 : abuseMail(body.source, zone);
  }
  const row = await one(
    "select id,state,recipient,sender from deliveries join messages using(ref) where bounce_hash=$1",
    [hash(body.address)],
  );
  if (
    !row ||
    body.address.split("@")[1] !== bounceDomain(row.sender.split("@")[1], cfg)
  )
    return 422;
  if (row.state === "sending") return 503;
  if (
    !["accepted", "unknown", "delayed", "delivered", "bounced"].includes(
      row.state,
    )
  )
    return 422;
  const proof = await dispatch(
    { name: body.exit, detail: node },
    { confirmBounce: hash(JSON.stringify(body)) },
  );
  if (proof?.confirmed !== true) return 503;
  if (body.source === undefined) return 204;
  const report = await parseReport(
    body.source,
    row.recipient,
    body.address,
    get,
  );
  if (!report) return 422;
  return (await recordReport(
    row.id,
    report.action,
    report.status,
    report.trusted,
  ))
    ? 204
    : 503;
}
export function reports(app, dispatch, cfg = config()) {
  if (!cfg) return;
  let active = 0;
  app.post(
    "/bounce-report",
    rateLimit({ windowMs: 60000, limit: 240 }),
    (req, res, next) => {
      if (
        active >= 12 ||
        !req.is("application/json") ||
        !/^\d+$/.test(req.get("content-length")) ||
        Number(req.get("content-length")) > 701000
      )
        return res.sendStatus(503);
      active++;
      let done = false;
      const release = () => {
        if (!done) {
          active--;
          done = true;
        }
      };
      res.once("close", release);
      res.once("finish", release);
      next();
    },
    express.json({ limit: 701000, inflate: false }),
    async (req, res) => {
      try {
        res.status(await receive(req.body, cfg, dispatch)).end();
      } catch {
        res.status(503).end();
      }
    },
  );
}

export async function receivers(cfg) {
  return (await list("Exit Nodes")).filter(
    (n) =>
      n.detail.verified && (!cfg.exits.length || cfg.exits.includes(n.name)),
  );
}

// Verify negotiates STARTTLS and quits without a sender, credentials or DATA.
export async function checkListener(node, dispatch, options = {}) {
  const response = await dispatch(node, { bounceReady: true }).catch(
    () => null,
  );
  const signed = response?.ready === true;
  if (!signed) return { signed, starttls: "skipped" };
  const transport = nodemailer.createTransport({
    host: node.detail.ip,
    port: 25,
    secure: false,
    requireTLS: true,
    name: host,
    tls: {
      servername: node.name,
      rejectUnauthorized: true,
      minVersion: "TLSv1.2",
    },
    connectionTimeout: 6000,
    greetingTimeout: 5000,
    socketTimeout: 5000,
    logger: false,
    debug: false,
    ...options,
  });
  try {
    await transport.verify();
    return {
      signed,
      starttls: "verified",
      ...(response.abuse === true ? { abuse: true } : {}),
    };
  } catch (error) {
    return {
      signed,
      starttls: ["ETIMEDOUT", "ECONNECTION", "ESOCKET", "ETLS"].includes(
        error.code,
      )
        ? error.code
        : "unavailable",
    };
  } finally {
    transport.close();
  }
}
