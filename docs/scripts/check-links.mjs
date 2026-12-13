// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

// Checks internal URLs in the generated site for the configured base path.
//
// Usage: node scripts/check-links.mjs [--dir public] [--base /pola/]
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, posix, resolve } from "node:path";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    dir: { type: "string", default: "public" },
    base: { type: "string", default: "/pola/" },
  },
});

const root = resolve(values.dir);
const base = values.base.endsWith("/") ? values.base : `${values.base}/`;

if (!existsSync(root)) {
  console.error(`check-links: ${values.dir} does not exist; build the site first`);
  process.exit(2);
}

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(path);
    else yield path;
  }
}

const decodeEntities = (s) =>
  s.replace(/&(amp|quot|#34|#39|#x27|lt|gt);/g, (_, e) => ({ amp: "&", quot: '"', "#34": '"', "#39": "'", "#x27": "'", lt: "<", gt: ">" })[e]);

const URL_ATTR = /\s(?:href|src|poster|data-offline-search-index-json-src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/gi;
const SRCSET_ATTR = /\ssrcset\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
const META_REFRESH = /<meta\s[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*"[^"]*?url=([^"]+)"/gi;

function extractUrls(html) {
  // Keep opening script/style tags to check their URL attributes.
  const stripped = html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/(<(script|style)\b[^>]*>)[\s\S]*?<\/\2>/gi, "$1");
  const urls = [];
  for (const m of stripped.matchAll(URL_ATTR)) urls.push(m[1] ?? m[2] ?? m[3]);
  for (const m of stripped.matchAll(SRCSET_ATTR)) {
    for (const candidate of (m[1] ?? m[2]).split(",")) urls.push(candidate.trim().split(/\s+/)[0]);
  }
  for (const m of stripped.matchAll(META_REFRESH)) urls.push(m[1].trim());
  return urls.filter(Boolean).map(decodeEntities);
}

function fileExists(path) {
  if (!existsSync(path)) return false;
  return statSync(path).isFile() || existsSync(join(path, "index.html"));
}

function check(url, sourceFile) {
  if (url.startsWith("#") || url.startsWith("//") || /^[a-z][a-z0-9+.-]*:/i.test(url)) return null;

  const path = url.split(/[?#]/, 1)[0];
  if (path === "") return null;

  let target;
  if (path.startsWith("/")) {
    if (!path.startsWith(base)) return `root-relative URL is missing base path ${base}`;
    target = path.slice(base.length);
  } else {
    const rel = posix.normalize(posix.join(posix.relative(root, dirname(sourceFile)), path));
    if (rel.startsWith("..")) return "relative URL escapes the site root";
    target = rel;
  }

  try {
    target = decodeURIComponent(target);
  } catch {
    return "malformed percent-encoding";
  }
  const file = join(root, target);
  if (!file.startsWith(root)) return "URL escapes the site root";
  return fileExists(file) ? null : `target not found: ${target || "/"}`;
}

const problems = [];
let pages = 0;
let checked = 0;

for (const file of walk(root)) {
  if (file.endsWith(".html")) {
    pages++;
    const rel = file.slice(root.length + 1);
    for (const url of new Set(extractUrls(readFileSync(file, "utf8")))) {
      checked++;
      const err = check(url, file);
      if (err) problems.push(`${rel}: ${url}: ${err}`);
    }
  } else if (/^offline-search-index\..+\.json$/.test(file.slice(root.length + 1))) {
    for (const entry of JSON.parse(readFileSync(file, "utf8"))) {
      checked++;
      const err = check(entry.ref, join(root, "index.html"));
      if (err) problems.push(`${file.slice(root.length + 1)}: ${entry.ref}: ${err}`);
    }
  }
}

if (pages === 0) {
  console.error(`check-links: no HTML files under ${values.dir}`);
  process.exit(2);
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  console.error(`\ncheck-links: ${problems.length} problem(s) in ${pages} pages`);
  process.exit(1);
}
console.log(`check-links: ${checked} URLs in ${pages} pages OK (base ${base})`);
