import React from "react";
import { Button } from "./button";
import { Input } from "./input";

const time = (value) => new Date(value).toLocaleString();

export function summary(exit) {
  if (!exit) return "Unknown";
  const names = "Spamhaus " + exit.lists.join(", ");
  if (exit.status === "listed") return "Listed · " + names;
  if (exit.status === "policy") return "Not blocked · " + names + " (policy)";
  if (exit.status === "clear") return "Not listed";
  return exit.listed ? "Unknown · last confirmed " + names : "Unknown";
}

export function BlocklistAlert({ status, open }) {
  const listed = status.exits.filter((exit) => exit.listed && exit.enabled);
  if (!listed.length) return null;
  return (
    <section className="panel" role="alert">
      <h2>
        {status.held
          ? "Mail is on hold: every enabled exit is on a blocklist"
          : "An exit is on a blocklist"}
      </h2>
      {listed.map((exit) => (
        <p key={exit.exit}>
          {exit.exit} · {exit.ip} · {summary(exit)} ·{" "}
          {exit.skipped
            ? "Skipped for delivery"
            : "Still delivering by your choice"}
        </p>
      ))}
      <Button onClick={open}>Review exits</Button>
    </section>
  );
}

export function Blocklists({ status, save }) {
  return (
    <div className="panel">
      <h2>Blocklist status</h2>
      <p>
        MailTunnel checks each exit in Spamhaus ZEN every hour, before delivery
        is enabled and after a recipient refuses its address. A listed exit is
        skipped for all recipients until a later check shows it is not listed.
        SMTP submission through it keeps working.
      </p>
      {status.held && (
        <p role="alert">
          Every enabled exit is listed. Mail waits and is retried on the normal
          schedule, unless a fallback relay is set.
        </p>
      )}
      {status.exits.map((exit) => (
        <div key={exit.exit}>
          <h3>
            {exit.exit} · {exit.ip}
          </h3>
          <p>
            <strong>{summary(exit)}</strong>
            {exit.references.map(({ reference, url }, index) => (
              <React.Fragment key={index}>
                {" · "}
                {url ? (
                  <a href={url} target="_blank" rel="noreferrer">
                    {reference || "Details"}
                  </a>
                ) : (
                  reference
                )}
              </React.Fragment>
            ))}
            {" · "}
            {exit.checked
              ? "Last check " + time(exit.checked)
              : "Not checked yet"}
          </p>
          {exit.status === "unknown" && exit.checked && (
            <p>
              The last check gave no usable answer: {exit.error}.{" "}
              {exit.confirmed
                ? "Last confirmed answer " + time(exit.confirmed) + "."
                : "There is no confirmed answer yet."}{" "}
              {exit.skipped && "The exit stays skipped."}
            </p>
          )}
          {exit.override && (
            <p>
              You chose to keep delivering through this exit on{" "}
              {time(exit.override)}. This ends when the listing clears.
            </p>
          )}
          {exit.removal.map((text) => (
            <p key={text}>{text}</p>
          ))}
          <div className="flex gap-3">
            <Button
              variant="outline"
              onClick={() =>
                save({ exit: exit.exit, action: "check" }, "blocklist")
              }
            >
              Check now
            </Button>
            {exit.skipped && (
              <Button
                variant="outline"
                onClick={() =>
                  confirm(
                    "Deliver through " +
                      exit.exit +
                      " although it is on a blocklist? Many recipients will refuse this mail or treat it as spam.",
                  ) &&
                  save(
                    { exit: exit.exit, action: "override", confirm: true },
                    "blocklist",
                  )
                }
              >
                Deliver anyway
              </Button>
            )}
            {exit.override && (
              <Button
                variant="outline"
                onClick={() =>
                  save({ exit: exit.exit, action: "enforce" }, "blocklist")
                }
              >
                Skip while listed
              </Button>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

export function BlocklistKey({ configured, save }) {
  return (
    <>
      <h2>Spamhaus key</h2>
      <p>
        {configured
          ? "A Data Query Service key is saved. Checks use it."
          : "No key. Checks ask the Spamhaus name servers directly, which its free terms allow for small, non-commercial use. Add a free or paid Data Query Service key if checks show Unknown or your use is commercial."}
      </p>
      <form
        className="editor"
        onSubmit={async (event) => {
          event.preventDefault();
          const form = event.currentTarget;
          const key = new FormData(form).get("key").trim();
          if (await save({ kind: "Spamhaus key", key })) form.reset();
        }}
      >
        <label>
          Data Query Service key
          <Input name="key" type="password" autoComplete="off" required />
        </label>
        <Button>Save key</Button>
        {configured && (
          <Button
            type="button"
            onClick={() => save({ kind: "Spamhaus key", key: "" })}
          >
            Remove key
          </Button>
        )}
      </form>
    </>
  );
}
