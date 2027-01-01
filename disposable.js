import { readFileSync } from "node:fs";
import { domainToASCII } from "node:url";
import { get, put, q } from "./db.js";

export const source =
  "https://raw.githubusercontent.com/groundcat/disposable-email-domain-list/master/domains.txt";
const limit = 2 * 1024 * 1024,
  key = "disposableDomains",
  day = 86400000;
export function normalize(input) {
  if (
    typeof input !== "string" ||
    input.length > 1024 ||
    /[\s\x00-\x1f%#/?@:\\]/u.test(input)
  )
    throw Error("Malformed domain");
  const name = domainToASCII(input).replace(/\.$/, "");
  if (
    name.length > 253 ||
    !/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(
      name,
    )
  )
    throw Error("Malformed domain");
  return name;
}
export function parseList(text, previous = 0) {
  const lines = text.replace(/\r?\n$/, "").split(/\r?\n/);
  if (
    !text ||
    lines.length < Math.max(10000, previous * 0.8) ||
    lines.length > 100000
  )
    throw Error("Suspicious list size");
  const entries = new Set(lines.map(normalize));
  if (entries.size !== lines.length) throw Error("Duplicate domains");
  return entries;
}
const bundled = parseList(
  readFileSync(new URL("./disposable/domains.txt", import.meta.url), "utf8"),
);
let active = bundled,
  info = { status: "Bundled snapshot" },
  pending;
export function blocked(address, entries = active) {
  let name;
  try {
    name = normalize(address.slice(address.lastIndexOf("@") + 1));
  } catch {
    return false;
  }
  while (name.includes(".")) {
    if (entries.has(name)) return true;
    name = name.slice(name.indexOf(".") + 1);
  }
  return false;
}
export class DisposableError extends Error {
  constructor(address) {
    super("Disposable email domain rejected: " + address);
    this.status = 422;
  }
}
export async function checkRecipients(recipients, sender, channel, submissionExit) {
  const rejected = recipients.filter((a) => blocked(a));
  if (!rejected.length) return;
  await q(
    "insert into disposable_rejections(recipient,sender,channel,submission_exit) select unnest($1::text[]),$2,$3,$4",
    [rejected, sender, channel, submissionExit],
  );
  throw new DisposableError(rejected[0]);
}
export function details() {
  return { ...info, count: active.size, source };
}
export async function restore() {
  const stored = await get(key);
  if (stored) {
    active = parseList(stored.text, bundled.size);
    info = stored.info;
  } else await put(key, { text: serialize(), info });
}
function serialize() {
  return [...active].join("\n") + "\n";
}
export async function download(request = fetch) {
  const response = await request(source, {
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  if (
    response.status !== 200 ||
    !response.body ||
    Number(response.headers.get("content-length")) > limit
  ) {
    await response.body?.cancel();
    throw Error(
      response.status !== 200
        ? "HTTP " + response.status
        : "Invalid response size",
    );
  }
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.length;
    if (bytes > limit) throw Error("Download too large");
    chunks.push(chunk);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(
    Buffer.concat(chunks),
  );
}
export async function update(entries, prior, request) {
  const attempted = new Date().toISOString();
  try {
    const next = parseList(
      await download(request),
      Math.max(entries.size, bundled.size),
    );
    return {
      entries: next,
      info: { attempted, refreshed: attempted, status: "Updated" },
    };
  } catch (error) {
    return {
      entries,
      info: {
        ...prior,
        attempted,
        status: "Failed",
        error: error.message.slice(0, 150),
      },
    };
  }
}
export function refresh() {
  if (!pending)
    pending = (async () => {
      const next = await update(active, info);
      await put(key, {
        text: [...next.entries].join("\n") + "\n",
        info: next.info,
      });
      active = next.entries;
      info = next.info;
      return details();
    })().finally(() => {
      pending = null;
    });
  return pending;
}
export async function daily() {
  if (!info.attempted || Date.now() - Date.parse(info.attempted) >= day)
    await refresh();
}
export function routes(app) {
  app.post("/admin/disposable/refresh", async (req, res) =>
    res.json(await refresh()),
  );
  for (const format of ["txt", "json"])
    app.get("/admin/disposable/domains." + format, (req, res) => {
      res
        .attachment("domains." + format)
        .send(
          format === "txt" ? serialize() : JSON.stringify([...active]) + "\n",
        );
    });
}
