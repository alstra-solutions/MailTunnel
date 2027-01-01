import { Readable } from "node:stream";
import nodemailer from "nodemailer";
import { domain, lookup, safe } from "./dns.js";

export const fallbackName = "Fallback relay";

export function relaySettings(input) {
  const port = Number(input.port);
  if (
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535 ||
    !["implicit", "starttls"].includes(input.tls) ||
    typeof input.user !== "string" ||
    typeof input.password !== "string" ||
    input.user.length > 256 ||
    input.password.length > 1024 ||
    Boolean(input.user) !== Boolean(input.password)
  )
    throw Error("Invalid fallback relay settings");
  return {
    host: domain(input.host),
    port,
    tls: input.tls,
    user: input.user,
    password: input.password,
  };
}

async function relayAddresses(host, depth = 0) {
  const addresses = [
    ...(await lookup(host, "A")),
    ...(await lookup(host, "AAAA")),
  ];
  if (addresses.length || depth >= 4) return addresses;
  const [alias] = await lookup(host, "CNAME");
  return alias ? relayAddresses(domain(alias), depth + 1) : [];
}

export async function sendRelay(relay, job) {
  const addresses = await relayAddresses(relay.host).catch(() => []);
  if (!addresses.length || !addresses.every(safe)) return { state: "deferred" };
  const smtp = nodemailer.createTransport({
    host: addresses[0],
    port: relay.port,
    secure: relay.tls === "implicit",
    requireTLS: relay.tls === "starttls",
    tls: {
      servername: relay.host,
      rejectUnauthorized: true,
      minVersion: "TLSv1.2",
    },
    auth: relay.user ? { user: relay.user, pass: relay.password } : undefined,
    connectionTimeout: 15000,
    greetingTimeout: 30000,
    socketTimeout: 600000,
  });
  let started = false;
  try {
    const raw = Readable.from(
      (function* () {
        started = true;
        yield Buffer.from(job.raw, "base64");
      })(),
    );
    const receipt = await smtp.sendMail({
      envelope: { from: job.from, to: [job.to] },
      raw,
    });
    return { state: "accepted", code: 250, response: receipt.response };
  } catch (error) {
    return {
      state: error.responseCode >= 500 ? "failed" : "deferred",
      code: error.responseCode,
      status: error.response?.match(/^\d{3}[ -]([45]\.\d+\.\d+)/)?.[1],
      stage: error.command,
      response: error.response,
      lostAfterData: started && !error.responseCode,
    };
  } finally {
    smtp.close();
  }
}
