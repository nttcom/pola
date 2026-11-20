# Pola documentation site

Source of <https://nttcom.github.io/pola/>, built with Hugo and the Docsy theme.
The `develop` branch is the source of truth; every push to it is deployed.

| Component           | Version | Managed by                        |
| ------------------- | ------- | --------------------------------- |
| Hugo                | 0.170.0 | `.github/workflows/docs.yml` (CI) |
| Docsy (Hugo Module) | 0.18.1  | `go.mod`                          |
| Sass                | 1.106.1 | `sass-embedded` in `package.json` |
| Node.js             | 24      | `.github/workflows/docs.yml`      |

## Layout

- `content/en/`: pages (English only). Headings in the body start at `##`
  because the front matter `title` is the page's `#`.
- `schemas/`: JSON Schemas for `polad.yaml` and the `pola` policy file, mounted at `/schemas/`.
- `figures/`: images used by the repository README; not published on the site.
- `assets/scss/`: Pola styling on top of Docsy.
- `static/`: favicons, the home page logo (`images/pola.png`), and other static files.
- `layouts/_shortcodes/`: `static-url` (URL of a static file, honoring the base path) and `repo-url` (URL of a repository file on `params.github_branch`).
- `scripts/check-links.mjs`: post-build link checker.

Go modules are only used to fetch Docsy; `docs/go.mod` is a nested module and does not affect the root module.

## Local development

Requires Hugo 0.170.0 or later, Node.js 24, and Go (Hugo fetches Docsy as a Go module).
Hugo is not installed by npm: use `brew install hugo` on macOS or see <https://gohugo.io/installation/>.
`make docs-setup` checks the tools and runs `npm ci`, which installs `sass-embedded`.
It provides the `sass` command Hugo needs, and the `npm run` scripts put it on `PATH`.

```sh
make docs-setup   # check tools, then npm ci
make docs-serve   # http://localhost:1313/
```

## Production build

```sh
make docs-build
```

This builds with the `/pola/` base path used in production (`--gc --minify`), then runs `npm run check:links`.

`refLinksErrorLevel: ERROR` fails the build on a broken `ref`, and `--panicOnWarning` on any warning.

## Writing pages

Organization, canonical sources, and writing rules are on the site under
[Developer Guide > Documentation](https://nttcom.github.io/pola/docs/developer/documentation/)
(`content/en/docs/developer/documentation.md`).

## Updating dependencies

Dependabot does not manage `docs/` (see `.github/dependabot.yml`): Hugo, Sass and Docsy are updated together by hand.

1. Check the Hugo version required by the new Docsy release, and pick a compatible Sass version.
2. Update Docsy and the generated npm workspace:

   ```sh
   cd docs
   npm run update:docsy   # update module, npm workspace, and lockfile
   ```

   Bump `sass-embedded` in `package.json` as needed, then `npm install`.
   `hugo mod npm pack` generates the ignored `packages/hugoautogen/hugo_packagemeta.json`.
   Commit `packages/hugoautogen/package.json` and the `workspaces` entry.
3. Update `HUGO_VERSION` and `HUGO_SHA256` in `.github/workflows/docs.yml`, `module.hugoVersion.min` in `hugo.yaml`, and the version table above.
4. Verify: `make docs-build`, then check `/pola/_print/docs/`, search, and the home page in `npm run serve`.

## Publishing

`.github/workflows/docs.yml` builds documentation PRs and deploys pushes to `develop` and manual runs.
