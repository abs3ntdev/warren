# warren web UI

Single-page admin UI for warren: dashboard, query log, devices, groups and schedules, blocklists,
rewrites and views, upstreams, settings with config history. It covers the same ground as
AdGuard Home's UI, built for warren's model (groups, schedules, explain chains, plugins). No
AdGuard code or assets are used.

Stack: SvelteKit 3 (adapter-static, SPA fallback) + Svelte 5 + TypeScript + Tailwind 4, uPlot
for charts. No component library. `pnpm build` writes static files to `ui/build/`.

![dashboard](docs/dashboard.png)

| | |
|---|---|
| ![query log](docs/querylog.png) | ![groups](docs/groups.png) |
| ![device](docs/device.png) | ![upstreams](docs/upstreams.png) |
| ![blocklists](docs/blocklists.png) | ![settings](docs/settings.png) |

## Develop

```sh
cd ui
pnpm install
pnpm dev                                    # http://localhost:5173 with the in-browser mock API
VITE_MOCK=0 WARREN_API=http://127.0.0.1:8053 pnpm dev   # against a real warren (proxies /api)
pnpm check                                  # svelte-check (CI gate)
pnpm build                                  # static output in build/
pnpm screenshots                            # after build: refresh docs/*.png (needs Chromium)
```

`just ui` from the repo root runs install, check and build.

## Data layer

- `src/lib/api.ts` is the only typed client. Every call goes to `/api/v1/...` with
  `Authorization: Bearer <token>` (the token comes from `POST /auth/login` and is kept in `localStorage`).
  A `401` drops the token and shows the login screen.
- `API.md` is the REST contract the UI assumes. The server's `docs/API.md` is authoritative.
- `src/lib/types.ts` holds the wire types. The query-history types are exactly the pg-querylog
  `search` / `stats` / `client_summary` results (PLUGINS.md). Devices are the devices plugin `list`.
- `src/lib/mock/` is a deterministic in-browser backend seeded with about 24h of realistic history. It
  implements the same filter, keyset-cursor and bucketing semantics as pg-querylog and trickles new
  rows in for the live tail. It is on by default until the server API ships. Build with `VITE_MOCK=0`, or
  toggle it per browser in Settings (`localStorage['warren.mock']`).

## Serving

The build is plain static files. Serve `ui/build/` at `/` with `index.html` as the fallback for any
unknown non-`/api` path (SPA routing). The UI expects the API on the same origin.

warren does not serve the UI itself. Build with `VITE_MOCK=0 pnpm build` and put it behind a reverse
proxy. Example Caddy site (keep it LAN/tailnet only, since the API is an admin surface). Use `route` so
the `abort` runs before the proxy (Caddy otherwise reorders directives), and don't allow the docker
bridge ranges if tunnels like newt/cloudflared reach Caddy from there:

```caddyfile
@warren_ui host warren.example.com
route @warren_ui {
	@outside not remote_ip 192.168.0.0/16 100.64.0.0/10
	abort @outside
	reverse_proxy /api/* 192.168.0.229:8053
	root * /srv/warren-ui
	try_files {path} /index.html
	file_server
}
```

Log in with an `api.tokens` entry: username = token name, password = token value.

## Layout

```
src/lib/api.ts            typed REST client
src/lib/types.ts          wire types
src/lib/mock/             mock backend
src/lib/palette/          command palette + registry (see Command palette)
src/lib/components/       Chart (uPlot), TopList, WeekTimeline, Modal, TagInput, ...
src/routes/               +page.svelte per page; devices/[ip] is the per-client view
```

Imports use Node subpath imports (`#lib/...`, declared in `package.json`). SvelteKit 3 removed `$lib`.

## Command palette

`Ctrl+K` / `Cmd+K` (or `/` outside text fields) opens a search palette from any page. The mobile
header and the sidebar have a Search button. It searches pages, actions (flush cache, refresh lists,
pause blocking, theme, sign out), settings sections, and lists fetched from the API: devices (name,
ip, mac), top domains (`/stats`), rewrites, blocklists, groups and upstreams. Each list is cached for
30 s. Ranking uses [fuzzysort](https://github.com/farzher/fuzzysort). A query that looks like a
domain adds domain actions: open in query log, explain, test against blocklists, allow / block for
1h (temp rules). Recent picks are kept in `localStorage['warren.palette.recent']`. ARIA: combobox
input, listbox options and `aria-activedescendant`. Arrows, Enter and Esc work (Esc first leaves a
detail view). "Pause blocking 5m" only explains that the server has no pause endpoint yet.

Files live in `src/lib/palette/`: `registry.ts` (API), `defaults.ts` (built-in entries),
`CommandPalette.svelte`, `SearchButton.svelte`. To add a page or action, register it in a module
the palette loads. Import your module from `defaults.ts`, or add the calls there:

```ts
import { registerPage, registerCommand, registerSource, registerDomainAction } from '#lib/palette/registry.ts';

registerPage({ href: '/clients', label: 'Clients', keywords: ['per-client', 'rules'] });
registerCommand({ id: 'cmd:refresh-catalog', title: 'Refresh catalog', admin: true,
	run: async (ctx) => { await api.x(); ctx.notify('done'); ctx.close(); } });
registerSource({ id: 'catalog', group: 'Catalog', ttlMs: 60_000,
	load: async () => (await api.catalog()).map((c) => ({ id: `catalog:${c.id}`, title: c.name, href: `/catalog#${c.id}` })) });
registerDomainAction({ id: 'allow', order: 40, admin: true, title: (d) => `Allow ${d}`,
	href: (d) => `/clients?allow=${encodeURIComponent(d)}` }); // same id replaces the built-in one
```

Items have `href` (navigate), `run(ctx)` (action) or both. `ctx` provides `close()`, `goto()`,
`notify()` and `show({title, lines, link})`, which renders a read-only detail panel. `admin: true`
hides an entry for `read` tokens. Call `invalidateSources(id)` after writes. Every `register*`
returns an unregister function.
