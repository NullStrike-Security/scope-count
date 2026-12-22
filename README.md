# scope_count

Gives a rough count of the web scope of your code before a penetration test scoping call with NullStrike Security.

**This is a quick first estimate, not a fully accurate number.** When you have time, count your pages and endpoints by
hand, or keep an up-to-date document of them, and use that number over this one. The script says the same on every run.

Before a first test you are asked for your page and endpoint count, and most teams have to guess. This script
gives you a starting number from your own repo.

Download `scope_count.py`, put it in your repo folder, and run:

```
python3 scope_count.py .
```

You need Python 3.8 or newer. There is nothing to install. The end of the output has a plain text block to paste
into your email or Slack message to us.

## What it does with your code

- It runs on your machine and opens no network connection.
- It only reads. It never changes or creates a file in your repo.
- It prints counts. It never prints source code, route paths, passwords or keys. `--verbose` adds file names and line numbers.
- It does not look for vulnerabilities, and it gives no price or time estimate.

It is one file, `scope_count.py`, so you can read it before you run it.

## What it reads

It looks at your manifest files and imports to see which stacks you use, then counts only for those:

| Language | Frameworks |
|---|---|
| JavaScript, TypeScript | Next.js, Express, Fastify, NestJS, Koa, Hono, Remix / React Router, Nuxt, SvelteKit |
| Python | FastAPI, Django, Django REST Framework, Flask, Starlette |
| Go | Gin, Echo, Fiber, Chi, net/http (with gorilla/mux) |
| Java, Kotlin | Spring Boot |
| C# | ASP.NET Core |
| Ruby, PHP | Rails, Laravel, Symfony |
| Rust | Axum, Actix-web |
| API specs | OpenAPI / Swagger files, GraphQL schemas |

One repo can hold several apps. Each gets its own line.

## What it counts

- **Pages**, static and dynamic. `/users/[id]` is dynamic. A leading `/[locale]` is not, because it only sets the language.
- **API endpoints** by method. One path with GET and POST is two endpoints. A route that returns HTML is a page, and
  its POST side is an endpoint.
- **OpenAPI and GraphQL** operations, on their own lines.
- **WebSocket** routes, and **Next.js server actions**, which take POST requests but have no route.
- **Files** with login, JWT, OAuth, SAML, SSO, session or role checks.
- **Uploads, webhooks and payment callbacks, admin areas, tenant IDs** such as `org_id` in routes or middleware.

## What it ignores

- These folders: `.git`, `node_modules`, `vendor`, `dist`, `build`, `.next`, `.nuxt`, `out`, `target`, `bin`, `obj`,
  `__pycache__`, `venv`, `.venv`, `coverage`, `.svelte-kit`, `.output`, `.vercel`, `.turbo`, `.tox`, `site-packages`
- Test folders (`test`, `tests`, `__tests__`, `spec`, `e2e`) and test files
- Links, binary files, bundled one-line files, and code files over 2 MB

If your own code sits in a folder with one of these names, such as `src/vendor`, the output says so.

## Options

| Option | What it does |
|---|---|
| `--verbose` | Lists the file and line behind each count, so you can check it |
| `--json` | Prints the counts as JSON. The notice goes to stderr |
| `--exclude DIR` | Skips one more folder, by name or path. Can be repeated |

## What it can miss

It reads code as text and does not run it. If it sees a router it cannot read, such as TanStack Router, Vue Router or
tRPC, the output names it. Tell us on the call if you have:

- routes created at runtime, or added by a library such as an admin panel or login package
- a GraphQL schema written in code, not in `.graphql` files
- the same router mounted at two paths, which counts once
- other repos or outside APIs that belong to the test

## For maintainers

Tests: `python3 -m unittest discover -s tests`

To add a framework, write a `parse_x(src)` function and add one line to `FRAMEWORKS`.

MIT License, see `LICENSE`. Copyright (c) 2026 NullStrike Security. https://nullstrikesecurity.com
