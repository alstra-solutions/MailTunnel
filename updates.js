export async function update(url) {
  const target = new URL(url);
  if (target.protocol !== "https:" || target.username || target.password)
    throw Error();
  const response = await fetch(target, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  await response.body?.cancel();
  if (!response.ok) throw Error();
}

export function controllerConfigured(env) {
  try {
    const target = new URL(env.UPDATE_HOOK);
    return (
      target.protocol === "https:" &&
      !target.username &&
      !target.password &&
      !target.hash
    );
  } catch {
    return false;
  }
}
export function updateManager({ db, dispatch, env, trigger = update }) {
  let pending = false,
    last = 0;
  return async function manage(name, checkOnly) {
    if (pending) throw Error("Already updating");
    pending = true;
    try {
      let node;
      if (name) {
        let detail = await db.find("Exit Nodes", name);
        if (!detail?.verified || !detail.paused)
          throw Error("Verify and pause the exit first");
        node = { name, detail };
      }
      let enabled = node
        ? (await dispatch(node, { checkUpdate: true })).configured === true
        : controllerConfigured(env);
      if (checkOnly)
        return enabled ? "Updater configured" : "Updater unavailable";
      if (!enabled || Date.now() - last < 60000) throw Error();
      if (
        await db.one("select 1 from deliveries where state='sending' limit 1")
      )
        throw Error("Delivery in progress");
      last = Date.now();
      if (node) {
        if (!(await dispatch(node, { update: true })).accepted) throw Error();
      } else await trigger(env.UPDATE_HOOK);
      return "Deployment accepted. Verify health after the rebuild.";
    } finally {
      pending = false;
    }
  };
}
