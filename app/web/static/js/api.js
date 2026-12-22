// Same-origin JSON calls. A 401 on any call except sign-in means the session
// ended; listeners (main.js) return the user to the sign-in screen.

const listeners = new Set();
export const onSessionEnded = (fn) => listeners.add(fn);

export async function api(path, { method = "GET", body } = {}) {
  let res;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    return { ok: false, status: 0, body: { error: "The app is not responding. Check that it is still running." } };
  }
  let data = {};
  try { data = await res.json(); } catch { /* empty body */ }
  if (res.status === 401 && path !== "/api/login") listeners.forEach((fn) => fn());
  return { ok: res.ok, status: res.status, body: data };
}
