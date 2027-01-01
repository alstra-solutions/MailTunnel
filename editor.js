import { origin, one, random, hash } from "./db.js";
export function editor(app) {
  const sessions = new Map();
  setInterval(() => {
    for (let [key, s] of sessions)
      if (s.expires < Date.now()) sessions.delete(key);
  }, 60000).unref();
  app.post("/v1/templates/:id/edit", async (req, res) => {
    let row = await one(
      "select id from resources where kind='Templates' and name=$1",
      [req.params.id],
    );
    if (!row) return res.sendStatus(404);
    let token = random();
    sessions.set(hash(token), {
      id: row.id,
      expires: Date.now() + 3600000,
      owner: req.accountId,
    });
    res.json({
      data: { session_hash: token, edit_url: origin + "/#edit=" + token },
    });
  });
  app.post("/template-session", async (req, res) => {
    if (req.headers.origin !== origin) return res.sendStatus(403);
    let { token, html } = req.body,
      grant = sessions.get(hash(token));
    if (
      !grant ||
      grant.expires < Date.now() ||
      !(await one(
        "select 1 from resources where kind='Account Keys' and id=$1",
        [grant.owner],
      ))
    )
      return res.sendStatus(403);
    if (
      html !== undefined &&
      (typeof html !== "string" || html.length > 300000)
    )
      throw Error();
    let row =
      html === undefined
        ? await one(
            "select detail from resources where id=$1 and kind='Templates'",
            [grant.id],
          )
        : await one(
            "update resources set detail=detail||$2::jsonb where kind='Templates' and id=$1 returning detail",
            [grant.id, { html }],
          );
    if (!row) return res.sendStatus(404);
    res.json({ name: row.detail.name, html: row.detail.html });
  });
}
