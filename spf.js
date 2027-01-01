import ip from "ipaddr.js";
import { lookup, safe } from "./dns.js";
const policy = /^v=spf1(?:\s|$)/i;
export function spfRecord(rows) {
  let records = rows.filter((r) => policy.test(r));
  if (records.length > 1)
    throw Error("Multiple SPF records. Consolidate them first.");
  return records[0];
}
function parseIP(term) {
  let [family, range] = term.split(/:(.*)/s);
  let cidr = ip.parseCIDR(
    range.includes("/") ? range : range + (family === "ip4" ? "/32" : "/128"),
  );
  if (cidr[0].kind() !== (family === "ip4" ? "ipv4" : "ipv6"))
    throw Error("Invalid SPF address");
  return cidr;
}
export function includesIP(term, address) {
  let [network, bits] = parseIP(term),
    peer = ip.parse(address);
  return peer.kind() === network.kind() && peer.match(network, bits);
}
function split(record) {
  let terms = record.trim().split(/\s+/).slice(1);
  if (
    !terms.length ||
    terms.some((t) => t.includes("%")) ||
    terms.filter((t) => /^[+?~-]?all$/i.test(t)).length !== 1 ||
    !/^[-~?]all$/i.test(terms.at(-1))
  )
    throw Error(
      "Review macros, redirect or missing/unsafe terminal all manually.",
    );
  return { tail: terms.pop(), terms };
}
export async function flattenPolicy(
  name,
  get = lookup,
  budget = { left: 10 },
  chain = [],
  analysis,
) {
  name = name.toLowerCase();
  if (chain.includes(name) || !/^[a-z0-9_.-]{1,253}$/.test(name))
    throw Error("Invalid SPF include chain");
  let record = spfRecord(await get(name, "TXT"));
  if (!record) throw Error("Missing SPF include");
  let { terms } = split(record),
    ips = [];
  for (let item of terms) {
    let part = item.toLowerCase().replace(/^\+/, "");
    if (part.startsWith("include:")) {
      if (--budget.left < 0) throw Error("SPF exceeds ten lookups");
      ips.push(
        ...(await flattenPolicy(
          part.slice(8),
          get,
          budget,
          [...chain, name],
          analysis,
        )),
      );
    } else if (/^ip[46]:/.test(part)) {
      parseIP(part);
      ips.push(part);
    } else if (analysis && /^(?:a|mx)(?::[a-z0-9_.-]+)?$/.test(part)) {
      if (--budget.left < 0) throw Error("SPF exceeds ten lookups");
      analysis.dynamic = true;
    } else
      throw Error("Only positive IP and include terms can be flattened safely");
  }
  return [...new Set(ips)];
}
export const emptySPF =
  "No verified exit is authorized for SPF. In Exit Nodes, verify the server and select Authorize SPF. Delivery can stay paused. Publishing is suspended. Review existing DNS manually.";
export function sharedValue(ips) {
  if (!ips.length) return null;
  if (!ips.every((v) => safe(v) && ip.parse(v).kind() === "ipv4"))
    throw Error("Invalid exit IP");
  return [
    "v=spf1",
    ...[...new Set(ips)].sort().map((v) => "ip4:" + v),
    "-all",
  ].join(" ");
}
export async function planSPF(rows, ips, shared, get = lookup) {
  let current = spfRecord(rows);
  if (!ips.length) throw Error(emptySPF);
  let { terms, tail } = split(current || "v=spf1 -all");
  let literal = terms.map((t) => t.toLowerCase().replace(/^\+/, ""));
  let base = literal.filter((t) => t !== "include:" + shared);
  if (literal.length - base.length > 1)
    throw Error("Duplicate managed includes. Consolidate first.");
  let budget = { left: 10 },
    expanded = [],
    complete = true,
    other = [];
  for (let index = 0; index < literal.length; index++) {
    let term = literal[index];
    if (term === "include:" + shared) continue;
    other.push(terms[index]);
    if (/^ip[46]:/.test(term)) {
      parseIP(term);
      expanded.push(term);
      continue;
    }
    if (/^[-~?]/.test(term))
      throw Error("Review non-pass qualifiers before adding senders.");
    if (!/^(include:|a$|a[:/]|mx$|mx[:/]|exists:)/.test(term))
      throw Error("Review unsupported SPF mechanism manually.");
    if (--budget.left < 0) throw Error("SPF exceeds ten lookups");
    if (term.startsWith("include:")) {
      const analysis = {};
      expanded.push(
        ...(await flattenPolicy(term.slice(8), get, budget, [], analysis)),
      );
      if (analysis.dynamic) complete = false;
    } else complete = false;
  }
  let missing = ips
    .filter((addr) => !expanded.some((t) => includesIP(t, addr)))
    .map((addr) => "ip4:" + addr);
  let direct = [
    "v=spf1",
    ...[...new Set([...(complete ? expanded : other), ...missing])],
    tail,
  ].join(" ");
  let include = budget.left
    ? ["v=spf1", ...other, "include:" + shared, tail].join(" ")
    : null;
  let sharedPublished = false;
  if (literal.includes("include:" + shared) && include) {
    let record = spfRecord(await get(shared, "TXT"));
    sharedPublished = record === sharedValue(ips);
  }
  let ok =
    !!current &&
    (!literal.includes("include:" + shared)
      ? ips.every((addr) =>
          literal.some((t) => /^ip[46]:/.test(t) && includesIP(t, addr)),
        )
      : sharedPublished);
  return { current, direct, complete, include, lookups: 10 - budget.left, ok };
}
