import { lookup } from "./dns.js";

// Domains seen with their own DKIM key published. A later DNS problem holds
// queued mail instead of refusing a campaign halfway through.
const ready = new Set();

// true or false for a definite answer, undefined when DNS cannot tell.
export async function domainVerified(name, detail, resolve = lookup) {
  const record = "v=DKIM1; k=rsa; p=" + detail.public;
  if (ready.has(name + record)) return true;
  try {
    const found = (await resolve("mt._domainkey." + name, "TXT")).includes(record);
    if (found) ready.add(name + record);
    return found;
  } catch (error) {
    return error.message === "NXDOMAIN" ? false : undefined;
  }
}
