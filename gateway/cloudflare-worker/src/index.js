const URL_PATTERN = /^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/i;
const KEY = "active_backend_url";
function cors(request, env) {
  const origin = request.headers.get("origin") || "";
  const allowed = env.PARS_FRONTEND_ORIGIN && origin === env.PARS_FRONTEND_ORIGIN ? origin : "";
  return {
    "access-control-allow-origin": allowed,
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "X-API-Key, Authorization, Content-Type",
    "access-control-max-age": "600",
    "vary": "Origin",
  };
}
function json(data, status = 200, request, env) {
  const headers = new Headers({ "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  if (request && env) for (const [key, value] of Object.entries(cors(request, env))) if (value) headers.set(key, value);
  return new Response(JSON.stringify(data), { status, headers });
}
export default {
  async fetch(request, env) {
    const incoming = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(request, env) });
    if (incoming.pathname === "/_register" && request.method === "POST") {
      const supplied = request.headers.get("x-pars-registration-key") || "";
      if (!env.PARS_REGISTRATION_SECRET || supplied.length !== env.PARS_REGISTRATION_SECRET.length || supplied !== env.PARS_REGISTRATION_SECRET) return json({ error: "unauthorized" }, 401, request, env);
      let body;
      try { body = await request.json(); } catch { return json({ error: "invalid_json" }, 400, request, env); }
      const backend = String(body?.url || "").replace(/\/$/, "");
      if (!URL_PATTERN.test(backend)) return json({ error: "invalid_quick_tunnel_url" }, 400, request, env);
      await env.PARS_GATEWAYS.put(KEY, backend, { expirationTtl: 1800 });
      return json({ registered: true, expires_in_seconds: 1800 }, 200, request, env);
    }
    if (incoming.pathname === "/_status" && request.method === "GET") {
      const current = await env.PARS_GATEWAYS.get(KEY);
      if (!current) return json({ online: false }, 200, request, env);
      try {
        const health = await fetch(`${current}/health`, { signal: AbortSignal.timeout(4000) });
        return json({ online: health.ok }, 200, request, env);
      } catch {
        await env.PARS_GATEWAYS.delete(KEY);
        return json({ online: false }, 200, request, env);
      }
    }
    const backend = await env.PARS_GATEWAYS.get(KEY);
    if (!backend) return json({ error: "pars_backend_offline", retryable: true }, 503, request, env);
    const target = new URL(incoming.pathname + incoming.search, backend);
    const headers = new Headers(request.headers);
    headers.delete("host");
    headers.delete("x-pars-registration-key");
    try {
      const response = await fetch(new Request(target, { method: request.method, headers, body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body, redirect: "manual" }));
      const outHeaders = new Headers(response.headers);
      outHeaders.set("cache-control", "no-store");
      for (const [key, value] of Object.entries(cors(request, env))) if (value) outHeaders.set(key, value);
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers: outHeaders });
    } catch {
      await env.PARS_GATEWAYS.delete(KEY);
      return json({ error: "pars_backend_unreachable", retryable: true }, 503, request, env);
    }
  },
};
