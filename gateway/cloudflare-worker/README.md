# PARS free gateway setup

This Worker gives Vercel a stable `*.workers.dev` address while the Dell's Cloudflare Quick Tunnel URL changes. KV entries expire after 30 minutes; the Dell registrar refreshes every 10 minutes (144 writes/day, within the typical free KV write allowance).

## One-time setup

1. Create a Cloudflare Workers KV namespace named `PARS_GATEWAYS` in the Cloudflare dashboard.
2. Copy its namespace ID into `wrangler.toml`, replacing `REPLACE_WITH_YOUR_KV_NAMESPACE_ID`.
3. On the Lenovo or another development machine, install Node.js/npm and run `npx wrangler login` from this directory.
4. Create a strong random registration secret, then run `npx wrangler secret put PARS_REGISTRATION_SECRET` and paste it when prompted.
5. Deploy with `npx wrangler deploy`.
6. Copy the resulting `https://pars-free-gateway.<account>.workers.dev` URL.
7. On the Dell, set `PARS_GATEWAY_REGISTER_URL=https://...workers.dev/_register` and `PARS_GATEWAY_REGISTER_SECRET` to the same secret in `.env`.
8. Set the Vercel frontend API base URL to `https://...workers.dev` and redeploy the frontend once.

This uses Cloudflare Workers/KV free allowances, which are quota-limited and may change. No custom domain is required.

## Security notes

The registration secret is only for the Dell registrar and the Worker secret store. Never place it in Vercel/browser code. PARS still requires its own `X-API-Key` for protected API routes. Do not put a long-lived administrative API key in browser JavaScript for a public production frontend; add user authentication and a server-side session/proxy before exposing it to other users.

The Worker accepts only `https://<name>.trycloudflare.com` registration URLs. KV entries expire if the Dell stops refreshing. The Worker returns 503 when no current registration exists or the tunnel cannot be reached.
