import React, { useEffect, useState } from "react";
import { Button } from "./button";
import { Copy, Check } from "lucide-react";
function Field({ label, value }) {
  const [status, set] = useState("");
  return (
    <div className="dns-field">
      <dt>{label}</dt>
      <dd>
        <code>{value || "Unavailable"}</code>
        {value && (
          <Button
            variant="outline"
            size="sm"
            aria-label={"Copy " + label}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(value);
                set("Copied");
              } catch {
                set("Select manually");
              }
              setTimeout(() => set(""), 1800);
            }}
          >
            {status === "Copied" ? <Check /> : <Copy />}
            <span role="status">{status}</span>
          </Button>
        )}
      </dd>
    </div>
  );
}
export function Records({ records }) {
  const group = (r) =>
    r.scope.startsWith("Sender")
      ? "Identity"
      : r.scope.startsWith("Exit")
        ? "Exit"
        : r.scope.startsWith("Service") || r.scope.startsWith("Shared")
          ? "Service"
          : "Bounce & envelope";
  if (!records.length) return <p role="status">Checking records…</p>;
  return (
    <>
      <p>
        Publish one SPF policy per name. Keep SMTP and exit records DNS-only.
        TTL is a suggestion in seconds. Set PTR at the IP provider.
      </p>
      {Object.entries(
        Object.groupBy(
          records,
          (r) => r.zone || "Zone unavailable · " + r.name,
        ),
      ).map(([zone, rows]) => (
        <section className="zone" key={zone}>
          <h2>{zone}</h2>
          {Object.entries(Object.groupBy(rows, group)).map(([label, list]) => (
            <div key={label}>
              <h3>{label}</h3>
              {list.map((r, i) => {
                const diagnostic = ["STARTTLS", "CNAME", "TLS", "DNSBL"].includes(r.type);
                const options =
                  r.choices ||
                  (r.type === "MX"
                    ? r.value
                        .split("\n")
                        .filter((x) => /^10 /.test(x))
                        .map((x) => x.slice(3))
                    : r.scope === "Envelope" ||
                        r.scope === "Sender SPF" ||
                        r.value.startsWith("Set PUBLIC") ||
                        (r.scope.startsWith("Shared") &&
                          !r.value.startsWith("v=spf1"))
                      ? []
                      : [r.value]);
                return (
                  <div key={i} className="panel">
                    <span className={"tag " + (r.ok ? "accepted" : "failed")}>
                      {r.label || (r.ok ? "Pass" : "Check")}
                    </span>{" "}
                    <strong>
                      {r.scope} · {r.name}
                    </strong>
                    {diagnostic ? (
                      <p>{r.value}</p>
                    ) : (
                      <>
                        <dl className="dns-grid">
                          <Field label="Relative name" value={r.relative} />
                          <Field label="Full name" value={r.name} />
                          <Field label="Type" value={r.type} />
                          {r.type === "MX" && (
                            <Field label="Priority" value="10" />
                          )}
                          {r.type !== "PTR" && (
                            <Field label="TTL" value="300" />
                          )}
                        </dl>
                        {(!options.length || r.choices) && (
                          <p>
                            {r.value
                              .split("\n")
                              .filter((x) => !x.startsWith("v=spf1"))
                              .join(" · ")}
                          </p>
                        )}
                        <dl>
                          {options.map((value, j) => (
                            <Field
                              key={j}
                              label={
                                "Expected value" +
                                (r.choices
                                  ? j
                                    ? " · shared include"
                                    : " · direct"
                                  : "")
                              }
                              value={value}
                            />
                          ))}
                        </dl>
                      </>
                    )}
                    <p>
                      Observed ·{" "}
                      {r.actual.join(" · ") ||
                        (r.ok ? "None" : "No answer or lookup failed")}
                    </p>
                  </div>
                );
              })}
            </div>
          ))}
        </section>
      ))}
    </>
  );
}
export function Tester({ api, data }) {
  const [senders, set] = useState(),
    [error, fail] = useState(""),
    [busy, wait] = useState(false),
    [result, show] = useState();
  useEffect(() => {
    api("/admin/tester")
      .then(set)
      .catch(() => fail("Could not verify identities."));
  }, []);
  const activity = data.activity.find((row) => row.ref === result?.ref);
  return (
    <form
      className="panel"
      onSubmit={async (e) => {
        e.preventDefault();
        if (busy) return;
        wait(true);
        fail("");
        show(null);
        try {
          show(
            await api("/admin/tester", {
              sender: new FormData(e.target).get("sender"),
            }),
          );
        } catch {
          fail(
            "Submission could not be confirmed. Check Activity before retrying, then verify DKIM, DNS and limits.",
          );
        } finally {
          wait(false);
        }
      }}
    >
      <h2>Deliverability Tester</h2>
      <p>
        Send one random plain-text message to a new Maileroo test address.
        Maileroo receives your sender identity, public sending IP and headers.
        Anyone with the results URL may see the test.
      </p>
      {senders?.length ? (
        <>
          <label>
            Verified sender
            <select name="sender" required>
              {senders.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </label>
          <Button disabled={busy}>
            {busy ? "Submitting…" : "Send test email"}
          </Button>
        </>
      ) : (
        !error && (
          <p>
            {senders
              ? "Save a sender under Identities and publish its domain's DKIM record first."
              : "Checking identities…"}
          </p>
        )
      )}
      {error && <p role="alert">{error}</p>}
      {result && (
        <div role="status">
          <p>
            {result.id}@maileroo-tester.com · {activity?.state || result.state}{" "}
            {activity?.waiting_for}
          </p>
          <p>Wait for MX acceptance in Activity before checking the report.</p>
          <a
            rel="noreferrer"
            target="_blank"
            href={"https://maileroo.com/tools/free-mail-tester/" + result.id}
          >
            Open matching Maileroo results ↗
          </a>
        </div>
      )}
    </form>
  );
}
export function Complaints({ data, save }) {
  const cfg = data.bounce;
  const domains = data.resources
    .filter((x) => x.kind === "Domains")
    .map((x) => x.name);
  return (
    <>
      <h2>
        Review reports <a href="/admin/export/complaints">Export CSV ↓</a>
      </h2>
      <div className="panel">
        <strong>Abuse mailbox</strong>
        <p>
          {cfg
            ? cfg.shared
              ? "abuse@" + cfg.shared
              : domains.map((d) => "abuse@bounce." + d).join(", ") ||
                "Add a sender domain first."
            : "Native receivers disabled. Monitor your external abuse mailbox."}
        </p>
        <p>
          Upgrade every native receiver and verify MX and STARTTLS in DNS
          Health. Keep monitoring ISP feedback loops and each sender’s abuse
          mailbox. Treat reports as untrusted. Check the reference in Activity
          before suppressing the linked recipient across all senders.
        </p>
      </div>
      {data.complaints.length === 0 && <p>No reports yet.</p>}
      {data.complaints.map((c) => (
        <div className="panel" key={c.id}>
          <strong>
            {c.category} · {c.channel}
          </strong>{" "}
          <span className="tag">{c.resolution}</span>
          <p>
            {new Date(c.received).toLocaleString()} ·{" "}
            {c.ref
              ? [c.sender, c.destination, c.ref].join(" · ")
              : "No matching delivery"}
          </p>
          {c.note && <pre>{c.note}</pre>}
          {c.resolution === "pending" && (
            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                onClick={() => save({ id: c.id, action: "dismiss" }, "review")}
              >
                Dismiss
              </Button>
              {c.ref && ["abuse", "fraud", "virus"].includes(c.category) && (
                <Button
                  onClick={() =>
                    confirm(
                      "Suppress this delivery’s recipient for all senders?",
                    ) && save({ id: c.id, action: "suppress" }, "review")
                  }
                >
                  Suppress recipient
                </Button>
              )}
            </div>
          )}
        </div>
      ))}
    </>
  );
}
