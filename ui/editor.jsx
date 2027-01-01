import React, { useEffect, useState } from "react";
import { Button } from "./button";
export function Editor({ token }) {
  const [html, setHtml] = useState(""),
    [name, setName] = useState(""),
    [message, setMessage] = useState("Loading…");
  async function edit(save) {
    try {
      let r = await fetch("/template-session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, html: save ? html : undefined }),
      });
      if (!r.ok) throw Error();
      let data = await r.json();
      setName(data.name || "Email template");
      setHtml(data.html || "");
      setMessage(save ? "Saved" : "");
    } catch {
      setMessage(
        "Unable to access this template. Check the session and content size.",
      );
    }
  }
  useEffect(() => {
    edit(false);
  }, []);
  return (
    <section>
      <h1>{name || "Template editor"}</h1>
      <p>HTML source · Handlebars variables supported</p>
      <textarea
        aria-label="HTML source"
        rows="18"
        className="p-4 font-mono"
        value={html}
        onChange={(e) => setHtml(e.target.value)}
      />
      <p role="status">{message}</p>
      <Button disabled={!name} onClick={() => edit(true)}>
        Save template
      </Button>
    </section>
  );
}
