import seed from "./seed.json"; // your books as they were on 31 Dec 2026; used only until the first save
// Around the World in Books: tiny API. Everyone can read; only someone with the passcode can change anything.
const H = { "content-type": "application/json", "cache-control": "no-store" };
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: H });
const num = (x) => { const n = parseFloat(x); return Number.isFinite(n) ? n : null; };
const str = (x, n) => (typeof x === "string" ? x.slice(0, n) : "");

// The first version of the site stored two people's ratings. Turn that into Charlie-only data.
function migrate(o) {
  if (o && o.v === 2) return o;
  const s = { v: 2, books: {}, no1: "", worst: "", end: (o && o.picks && o.picks.end) || "" };
  const byTitle = {};
  for (const [id, b] of Object.entries((o && o.books) || {})) {
    if (!b || !b.t) continue;
    s.books[id] = { t: b.t, a: b.a || "", g: b.g || "", r: num(b.c) };
    byTitle[b.t] = id;
  }
  const p = (o && o.picks) || {};
  if (p.c6 && byTitle[p.c6]) s.no1 = byTitle[p.c6];
  if (p.cs && byTitle[p.cs]) s.worst = byTitle[p.cs];
  return s;
}

// Sign-in: a long-lived cookie set by the server after one correct passcode entry (the passcode itself is never kept in the browser).
async function token(env) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("bc1:" + env.PASSCODE));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function cookie(req, name) {
  for (const part of (req.headers.get("cookie") || "").split(/;\s*/)) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i) === name) return part.slice(i + 1);
  }
  return "";
}
async function authed(req, env) {
  if (!env.PASSCODE) return false;
  const h = req.headers.get("x-passcode");
  if (h && h === env.PASSCODE) return true;
  const c = cookie(req, "bc");
  return !!c && c === (await token(env));
}
const COOKIE = "HttpOnly; Secure; SameSite=Strict; Path=/";

async function load(env) {
  const raw = await env.KV.get("state2");
  if (raw) return JSON.parse(raw);
  const old = await env.KV.get("state"); // first-version data, if this project still has it; never modified here
  return old ? migrate(JSON.parse(old)) : seed;
}

function clean(b) {
  const o = { t: str(b.t, 200), a: str(b.a, 200), g: ["Female", "Male", "Other"].includes(b.g) ? b.g : "" };
  if (!o.t) return null;
  const r = num(b.r); o.r = r !== null && r >= 0.5 && r <= 5 ? Math.round(r * 2) / 2 : null;
  const pg = num(b.pg); if (pg > 0 && pg < 20000) o.pg = Math.round(pg);
  const py = num(b.py); if (py > 0 && py < 2100) o.py = Math.round(py);
  for (const k of ["sd", "fd"]) if (/^\d{4}-\d{2}-\d{2}$/.test(b[k] || "")) o[k] = b[k];
  if (b.isbn) o.isbn = str(b.isbn, 20);
  if (typeof b.cv === "string" && /^https:\/\//.test(b.cv)) o.cv = b.cv.slice(0, 300);
  return o;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (!path.startsWith("/api/")) return env.ASSETS.fetch(request);

    if (path === "/api/me") return J({ editor: await authed(request, env), configured: !!env.PASSCODE });
    if (path === "/api/logout" && request.method === "POST") {
      return new Response("{}", { headers: { ...H, "set-cookie": `bc=; Max-Age=0; ${COOKIE}` } });
    }

    if (path === "/api/state" && request.method === "GET") return J(await load(env));

    // Writing: needs the PASSCODE variable to be set in Cloudflare, and the right passcode.
    if (!env.PASSCODE) return J({ error: "No PASSCODE is set on the server, so editing is switched off." }, 503);
    if (!(await authed(request, env))) return J({ error: "Wrong passcode" }, 401);

    if (path === "/api/auth" && request.method === "POST") {
      return new Response(JSON.stringify({ ok: true }), { headers: { ...H, "set-cookie": `bc=${await token(env)}; Max-Age=31536000; ${COOKIE}` } });
    }

    if (path === "/api/state" && request.method === "PUT") {
      let p;
      try { p = await request.json(); } catch { return J({ error: "Bad JSON" }, 400); }
      const s = await load(env);
      for (const [id, b] of Object.entries(p.books || {})) {
        if (!/^[A-Z]{2}(-[A-Z]{3})?$/.test(id)) continue;
        if (b === null) delete s.books[id];
        else { const c = clean(b); if (c) s.books[id] = c; else delete s.books[id]; }
      }
      for (const k of ["no1", "worst"]) if (typeof p[k] === "string") s[k] = s.books[p[k]] ? p[k] : "";
      if (typeof p.end === "string" && (p.end === "" || /^\d{4}-\d{2}-\d{2}$/.test(p.end))) s.end = p.end;
      s.v = 2;
      await env.KV.put("state2", JSON.stringify(s));
      return J(s);
    }
    return new Response("Method not allowed", { status: 405 });
  },
};
