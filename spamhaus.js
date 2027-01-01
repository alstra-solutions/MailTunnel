import { Resolver } from "node:dns/promises";
import { lookup, safe } from "./dns.js";

// https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html
const blocking = {
  "127.0.0.2": "SBL",
  "127.0.0.3": "CSS",
  "127.0.0.4": "XBL",
  "127.0.0.9": "DROP",
  "127.0.0.30": "BCL",
};
// Describes the kind of address, not abuse. Never stops delivery by itself.
const policy = { "127.0.0.10": "PBL", "127.0.0.11": "PBL" };
const errors = {
  "127.255.255.250": "The Spamhaus key is disabled",
  "127.255.255.251": "Spamhaus refused the key",
  "127.255.255.252": "The list name is wrong",
  "127.255.255.254": "Spamhaus refused the query because it came through a public resolver or a network it cannot identify",
  "127.255.255.255": "Spamhaus refused the query because of too many queries",
};

export function interpret(codes) {
  const unknown = (error) => ({ status: "unknown", lists: [], error });
  const refused = codes.find((code) => code.startsWith("127.255.255."));
  if (refused)
    return unknown(
      errors[refused] || "Spamhaus returned error code " + refused,
    );
  const unexpected = codes.find((code) => !blocking[code] && !policy[code]);
  const named = (table) => [
    ...new Set(codes.map((code) => table[code]).filter(Boolean)),
  ];
  const lists = named(blocking);
  if (lists.length)
    return { status: "listed", lists: [...lists, ...named(policy)] };
  if (!codes.length || unexpected)
    return unknown("Unexpected answer " + (unexpected || "without a code"));
  return { status: "policy", lists: named(policy) };
}

// Spamhaus refuses public resolvers, so follow its current delegation and ask
// its name servers from this host, as a private recursive resolver would. The
// server names come from DNS each time. Their addresses are never fixed here.
export async function direct(zone) {
  const hosts = await lookup(zone, "NS", true);
  const addresses = [];
  for (const host of hosts.sort(() => Math.random() - 0.5)) {
    const found = await lookup(host, "A", true).catch(() => []);
    addresses.push(...found.filter(safe).slice(0, 1));
    if (addresses.length === 3) break;
  }
  if (!addresses.length) throw Error("No Spamhaus name server found");
  const resolver = new Resolver({ timeout: 4000, tries: 1 });
  resolver.setServers(addresses);
  return (name, type) => resolver.resolve(name, type);
}

// "clear" needs proof that the list answers this host: Spamhaus documents
// 127.0.0.2 as always listed and 127.0.0.1 as never listed.
export async function checkAddress(ip, { key, connect = direct } = {}) {
  const zone = key ? "zen.dq.spamhaus.net" : "zen.spamhaus.org";
  const unknown = (error) => ({
    status: "unknown",
    lists: [],
    references: [],
    error,
  });
  let query;
  try {
    query = await connect(zone);
  } catch {
    return unknown("The Spamhaus name servers could not be found");
  }
  const owner = (address) =>
    [...address.split(".").reverse(), ...(key ? [key] : []), zone].join(".");
  // null means the name does not exist, which is how a list says "not listed".
  async function codes(address) {
    try {
      return await query(owner(address), "A");
    } catch (error) {
      if (error.code === "ENOTFOUND") return null;
      throw error;
    }
  }
  try {
    const control = await codes("127.0.0.2");
    const proof = control && interpret(control);
    if (proof?.status !== "listed" || !proof.lists.includes("SBL"))
      return unknown(
        proof?.error || "The list did not return its own test entry",
      );
    const answer = await codes(ip);
    if (!answer) return { status: "clear", lists: [], references: [] };
    const result = interpret(answer);
    if (result.status === "unknown") return unknown(result.error);
    if (await codes("127.0.0.1"))
      return unknown("The list reports every address as listed");
    const records = await query(owner(ip), "TXT").catch(() => []);
    const references = records
      .map((record) => [record].flat().join(""))
      .map((text) => ({
        reference: text.match(/\bSBL(?:\d+|CSS)\b/)?.[0],
        url: text.match(/https:\/\/check\.spamhaus\.org\/[\w./-]*/)?.[0],
      }))
      .filter(({ reference, url }) => reference || url)
      .slice(0, 10);
    return { ...result, references };
  } catch {
    return unknown("Spamhaus did not answer");
  }
}

export function removal(lists) {
  const advice = [];
  if (lists.some((list) => ["SBL", "DROP", "BCL"].includes(list)))
    advice.push(
      "Only the internet provider responsible for this address can ask Spamhaus to remove an SBL, DROP or BCL listing. You cannot request it yourself. Open a ticket with the server's provider and quote the reference. The listing may cover a whole range, not something this server did. Spamhaus decides and never charges.",
    );
  if (lists.includes("CSS"))
    advice.push(
      "CSS listings usually expire about three days after the last detection. Fix the cause first. Whoever runs this server can then request removal at check.spamhaus.org.",
    );
  if (lists.includes("XBL"))
    advice.push(
      "XBL means signs of malware or an open proxy. Check the server first, then look up the address at check.spamhaus.org and follow the steps shown.",
    );
  if (lists.includes("PBL"))
    advice.push(
      "PBL is a policy list of addresses not expected to send mail directly. It does not stop delivery here, though some recipients refuse such addresses. Whoever runs a mail server on a static address can request an exclusion at check.spamhaus.org, unless the provider does not allow it.",
    );
  return advice;
}
