import { dkimVerify } from "mailauth";
import { lookup } from "./dns.js";
import { one } from "./db.js";

// The token proves correlation only. Require the recipient domain itself
// to sign the reporting identity, exact return address and entire report.
export async function authenticatedReport(
  raw,
  mail,
  address,
  recipient,
  get = lookup,
) {
  try {
    const domain = recipient.split("@")[1];
    const to = mail.to?.value,
      from = mail.from?.value;
    if (
      !domain ||
      to?.length !== 1 ||
      to[0].address?.toLowerCase() !== address ||
      from?.length !== 1
    )
      return false;
    const sender = from[0].address?.toLowerCase();
    if (!["mailer-daemon@" + domain, "postmaster@" + domain].includes(sender))
      return false;
    const count = (key) => mail.headerLines.filter((h) => h.key === key).length;
    const required = ["from", "to", "content-type"];
    if (
      required.some((k) => count(k) !== 1) ||
      count("dkim-signature") !== 1 ||
      count("content-transfer-encoding") > 0
    )
      return false;
    const result = await dkimVerify(raw, {
      strict: true,
      minBitLength: 2048,
      resolver: async (n, t) => {
        if (t !== "TXT" || !n.toLowerCase().endsWith("._domainkey." + domain))
          throw Error();
        const records = await get(n, "TXT");
        if (
          records.length !== 1 ||
          /(?:^|;)\s*t\s*=\s*[^;]*y/i.test(records[0])
        )
          throw Error();
        return records.map((v) => [v]);
      },
    });
    return result.results.some((r) => {
      const headers =
        r.signingHeaders?.headers.map((h) => h.split(":")[0].toLowerCase()) ||
        [];
      return (
        r.status.result === "pass" &&
        r.signatureTimeValid === true &&
        r.signingDomain.toLowerCase() === domain &&
        r.canonBodyLengthLimited === false &&
        r.canonBodyLength === r.canonBodyLengthTotal &&
        required.every((k) => headers.includes(k))
      );
    });
  } catch {
    return false;
  }
}

export async function recordReport(id, action, status, trusted) {
  const state = {
    failed: "bounced",
    delayed: "delayed",
    delivered: "delivered",
    abuse: "complained",
  }[action];
  if (!state) throw Error();
  const reason =
    (action === "failed" && status === "5.1.1") || action === "abuse"
      ? status
      : null;
  const receipt = await one(
    `with added as (
 insert into bounce_reports(delivery,action,status,trusted) values($1,$2,$3,$4)
 on conflict(delivery,action,status) do update set trusted=true,received=now()
 where excluded.trusted and not bounce_reports.trusted returning delivery),
 logged as (update deliveries set events=events||$5::jsonb,
 state=case when $4 and (state in ('accepted','unknown','delayed') or (state='delivered' and $6='complained')) then $6 else state end
 where id in(select delivery from added) returning recipient,state),
 blocked as (insert into suppressed(email,reason) select recipient,$7::text from logged where $4 and state=$6 and $7::text is not null on conflict do nothing)
 select exists(select from logged) or exists(select from bounce_reports where delivery=$1 and action=$2 and status=$3) as saved`,
    [
      id,
      action,
      status,
      trusted,
      JSON.stringify([
        {
          state: trusted ? state : "unverified_dsn",
          action,
          status,
          authenticated: trusted,
          time: new Date(),
        },
      ]),
      state,
      reason,
    ],
  );
  return receipt?.saved;
}
