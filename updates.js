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
