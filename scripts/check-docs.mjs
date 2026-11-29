#!/usr/bin/env node
// make docs: keep README.md, docs/, examples/ and CHANGELOG.md honest: every code sample comes from a runnable
// example. Node built-ins only.
//
// 1. Code in docs/ is never copied. MDX pages carry no fenced ts/js/python block: code comes only from
//    `<include lang="ts" meta='...'>../../examples/ts/<name>/main.ts#<region></include>` (fumadocs-mdx remarkInclude).
//    Every include points into examples/ (which `make examples` runs; each example asserts its own outcome), its
//    file exists, and its region exists. Regions are extracted exactly as fumadocs-mdx does (VS Code style markers,
//    nested markers skipped, common indentation removed), so what is checked here is what the site renders.
// 2. README.md cannot include files on GitHub, so each of its ts/python blocks is preceded by
//    `<!-- include: examples/<lang>/<name>/main.<ext>#<region> -->` and must equal that region byte for byte.
//    A ts/python block without the marker fails. A block preceded by
//    `<!-- output: examples/<lang>/<name>/main.<ext> [more ...] -->` must equal, byte for byte, the stdout of running
//    each listed example (stdin closed, no API keys), minus a final `<name>: ok` self-check line, so README output is
//    real output.
// 3. Relative links (markdown links and href attributes) resolve to files in the repo.
// 4. Every MDX page has a `title` and `description`; every page is listed in its folder's meta.json and every listed
//    page exists; docs/index.mdx carries a status label (Available, Beta, In development, Planned).
// 5. No em dash (U+2014) anywhere in README, CHANGELOG, docs or examples.
// 7. docs/reference/errors.mdx documents exactly the hitl.* codes used in ts/src and python/src.
// 6. Every example exists in both languages unless listed in ONE_LANGUAGE with the reason, and files the two twins
//    share by name outside main.* (policies) are identical, so both languages run the same policy.
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { fail, keylessEnv, log, repoRoot } from "./lib/proc.mjs";

// Frontmatter is parsed with core's YAML loader (the same strict loader policies use), so invalid YAML such as an
// unquoted ": " in a value fails here instead of in the docs site sync.
const coreRoot = join(repoRoot, "ts", "node_modules", "@viewportai", "core");
const coreExports = JSON.parse(readFileSync(join(coreRoot, "package.json"), "utf8")).exports;
const { loadYaml } = await import(pathToFileURL(join(coreRoot, coreExports["./yaml"].default)).href);

const EM_DASH = "\u2014";
const BANNED_FENCES = new Set(["ts", "tsx", "typescript", "js", "jsx", "javascript", "mjs", "py", "python"]);
const README_LANGS = { ts: "ts", typescript: "ts", python: "python", py: "python" };
/** Examples that exist in one language only, and why. */
const ONE_LANGUAGE = {
  "ts/ai-sdk": "the Vercel AI SDK is TypeScript only",
  "python/pydantic-ai": "Pydantic AI is Python only",
};

const problems = [];
const rel = (p) => relative(repoRoot, p);

function walk(dir, keep) {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    if (name === "node_modules" || name.startsWith(".") || name === "__pycache__") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p, keep));
    else if (keep(p)) out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------- region extraction (fumadocs-mdx remark-include)

const REGION_MARKERS = [
  { start: /^\s*\/\/\s*#?region\b\s*(.*?)\s*$/, end: /^\s*\/\/\s*#?endregion\b\s*(.*?)\s*$/ },
  { start: /^\s*<!--\s*#?region\b\s*(.*?)\s*-->/, end: /^\s*<!--\s*#?endregion\b\s*(.*?)\s*-->/ },
  { start: /^\s*\/\*\s*#region\b\s*(.*?)\s*\*\//, end: /^\s*\/\*\s*#endregion\b\s*(.*?)\s*\*\// },
  { start: /^\s*#[rR]egion\b\s*(.*?)\s*$/, end: /^\s*#[eE]nd ?[rR]egion\b\s*(.*?)\s*$/ },
  { start: /^\s*#\s*#?region\b\s*(.*?)\s*$/, end: /^\s*#\s*#?endregion\b\s*(.*?)\s*$/ },
];

function dedent(lines) {
  const min = lines.reduce((m, line) => {
    const match = line.match(/^(\s*)\S/);
    return match ? Math.min(m, match[1].length) : m;
  }, Number.POSITIVE_INFINITY);
  return min === Number.POSITIVE_INFINITY ? lines.join("\n") : lines.map((l) => l.slice(min)).join("\n");
}

/** The region's text as fumadocs-mdx renders it, or null when the region does not exist or never closes. */
function extractRegion(content, name) {
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    for (const re of REGION_MARKERS) {
      if (re.start.exec(lines[i])?.[1] !== name) continue;
      let depth = 1;
      const out = [];
      for (let j = i + 1; j < lines.length; j++) {
        if (re.start.exec(lines[j])) {
          depth++;
          continue;
        }
        const end = re.end.exec(lines[j]);
        if (end) {
          if (end[1] === name) depth = 0;
          else if (end[1] === "") depth--;
          else continue;
          if (depth > 0) continue;
          return dedent(out);
        }
        out.push(lines[j]);
      }
    }
  }
  return null;
}

/** Resolve `path#region` against a base dir. Returns { target, region, text } or pushes a problem. */
function resolveInclude(where, baseDir, spec) {
  const idx = spec.lastIndexOf("#");
  const path = idx === -1 ? spec : spec.slice(0, idx);
  const region = idx === -1 ? null : spec.slice(idx + 1);
  const target = resolve(baseDir, path);
  if (!rel(target).startsWith("examples/")) {
    problems.push(`${where}: must point into examples/`);
    return null;
  }
  if (!existsSync(target)) {
    problems.push(`${where}: file does not exist`);
    return null;
  }
  const content = readFileSync(target, "utf8");
  if (region === null) return { target, region, text: content };
  const text = extractRegion(content, region);
  if (text === null) {
    problems.push(`${where}: region "${region}" not found in ${rel(target)}`);
    return null;
  }
  if (text.trim() === "") problems.push(`${where}: region "${region}" is empty`);
  return { target, region, text };
}

// ---------------------------------------------------------------- pages

/** The repository README and the package READMEs: each ts/python block equals its example region. */
const readmes = ["README.md", "ts/README.md", "python/README.md"].map((f) => join(repoRoot, f));
const pages = [...readmes, ...walk(join(repoRoot, "docs"), (p) => /\.mdx?$/.test(p))];
let includes = 0;
let outputs = 0;

/** Run one example as `make examples` does (stdin closed, keyless) and return its trimmed stdout. */
function runExample(path) {
  const abs = join(repoRoot, path);
  if (!existsSync(abs)) return { error: "file does not exist" };
  const ts = path.endsWith(".ts");
  const cmd = ts ? process.execPath : "uv";
  const args = ts
    ? ["--experimental-strip-types", "--disable-warning=ExperimentalWarning", "main.ts"]
    : ["run", "--project", join(repoRoot, "python"), "--all-extras", "python", abs];
  const res = spawnSync(cmd, args, {
    cwd: ts ? dirname(abs) : repoRoot,
    env: keylessEnv(),
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: 120_000,
  });
  if (res.status !== 0)
    return { error: `exit ${res.status}: ${(res.stderr ?? "").trim().split("\n").slice(-3).join(" | ")}` };
  return { stdout: res.stdout.replace(/\s+$/, "") };
}
let readmeBlocks = 0;

for (const file of pages) {
  if (!existsSync(file)) {
    problems.push(`${rel(file)} is missing`);
    continue;
  }
  const text = readFileSync(file, "utf8");
  const lines = text.split("\n");
  const isReadme = readmes.includes(file);

  // 1 and 2. Fenced blocks.
  for (let i = 0; i < lines.length; i++) {
    const open = /^(\s*)(`{3,}|~{3,})\s*([\w-]+)?(.*)$/.exec(lines[i]);
    if (!open) continue;
    const fence = open[2];
    let end = i + 1;
    while (end < lines.length && !lines[end].trimStart().startsWith(fence)) end++;
    if (end >= lines.length) {
      problems.push(`${rel(file)}:${i + 1}: unclosed code fence`);
      break;
    }
    const lang = (open[3] ?? "").toLowerCase();
    if (!isReadme && BANNED_FENCES.has(lang)) {
      problems.push(`${rel(file)}:${i + 1}: ${lang} code must be included from examples/ with <include>, not copied`);
    }
    if (isReadme && README_LANGS[lang]) {
      const marker = /^<!--\s*include:\s*(\S+)\s*-->\s*$/.exec((lines[i - 1] ?? "").trim());
      if (!marker) {
        problems.push(`${rel(file)}:${i + 1}: ${lang} block needs <!-- include: examples/...#region --> above it`);
      } else {
        const where = `${rel(file)}:${i + 1}: <!-- include: ${marker[1]} -->`;
        const got = resolveInclude(where, repoRoot, marker[1]);
        if (got) {
          readmeBlocks++;
          if (!rel(got.target).startsWith(`examples/${README_LANGS[lang]}/`)) {
            problems.push(`${where}: a ${lang} block must come from examples/${README_LANGS[lang]}/`);
          }
          const block = lines.slice(i + 1, end).join("\n");
          if (block !== got.text) {
            const a = block.split("\n");
            const b = got.text.split("\n");
            const at = a.findIndex((l, k) => l !== b[k]);
            const n = at === -1 ? Math.min(a.length, b.length) : at;
            problems.push(
              `${where}: README block differs from the region at block line ${n + 1}\n      README:  ${JSON.stringify(a[n] ?? "<end>")}\n      example: ${JSON.stringify(b[n] ?? "<end>")}`,
            );
          }
        }
      }
    }
    const output = isReadme ? /^<!--\s*output:\s*(.+?)\s*-->\s*$/.exec((lines[i - 1] ?? "").trim()) : null;
    if (output) {
      const block = lines.slice(i + 1, end).join("\n");
      for (const example of output[1].split(/\s+/)) {
        const where = `${rel(file)}:${i + 1}: <!-- output: ${example} -->`;
        const got = runExample(example);
        if (got.error) problems.push(`${where}: ${got.error}`);
        // The example's own self-check line (`<name>: ok`) follows the program's output; the README shows the output.
        else if (got.stdout.replace(/\n[\w-]+: ok$/, "") !== block) {
          problems.push(
            `${where}: README output differs from the example's stdout\n      example: ${JSON.stringify(got.stdout)}`,
          );
        } else outputs++;
      }
    }
    i = end;
  }

  // 1. Includes.
  for (const m of text.matchAll(/<include([^>]*)>([^<]+)<\/include>/g)) {
    const spec = m[2].trim();
    const where = `${rel(file)}: <include>${spec}`;
    if (!/\blang="/.test(m[1])) problems.push(`${where}: needs lang="..."`);
    if (resolveInclude(where, dirname(file), spec)) includes++;
  }

  // 3. Relative links, ignoring anchors, absolute paths and URLs.
  for (const m of text.matchAll(/\]\(([^)\s]+)\)|href="([^"]+)"/g)) {
    const target = (m[1] ?? m[2] ?? "").split("#")[0];
    if (!target || /^[a-z]+:/i.test(target) || target.startsWith("/")) continue;
    const base = resolve(dirname(file), target);
    if (![base, `${base}.mdx`, `${base}.md`, join(base, "index.mdx")].some((p) => existsSync(p))) {
      problems.push(`${rel(file)}: broken link ${target}`);
    }
  }

  // 4. Frontmatter.
  if (file.endsWith(".mdx")) {
    const fm = /^---\n([\s\S]*?)\n---/.exec(text)?.[1];
    let data;
    try {
      data = fm === undefined ? undefined : loadYaml(fm).value;
    } catch (err) {
      problems.push(`${rel(file)}: frontmatter is not valid YAML: ${err instanceof Error ? err.message : String(err)}`);
      data = null;
    }
    if (data !== null) {
      for (const key of ["title", "description"]) {
        const value = data && typeof data === "object" ? data[key] : undefined;
        if (typeof value !== "string" || value.trim() === "") problems.push(`${rel(file)}: frontmatter needs ${key}`);
      }
    }
  }
}

// 4. meta.json lists exactly the pages in its folder.
const docsDir = join(repoRoot, "docs");
if (!existsSync(join(docsDir, "index.mdx"))) problems.push("docs/index.mdx is missing");
for (const meta of walk(docsDir, (p) => p.endsWith("meta.json"))) {
  const dir = dirname(meta);
  let listed = [];
  try {
    listed = (JSON.parse(readFileSync(meta, "utf8")).pages ?? []).filter((p) => !p.startsWith("---"));
  } catch (e) {
    problems.push(`${rel(meta)}: not valid JSON (${e.message})`);
  }
  for (const page of listed) {
    if (![join(dir, `${page}.mdx`), join(dir, page, "meta.json")].some((p) => existsSync(p))) {
      problems.push(`${rel(meta)}: lists ${page}, which does not exist`);
    }
  }
  for (const name of readdirSync(dir)) {
    // docs/assets holds README images and their capture files, not pages.
    const isPageDir = statSync(join(dir, name)).isDirectory() && join(dir, name) !== join(docsDir, "assets");
    const page = name.endsWith(".mdx") ? name.slice(0, -4) : isPageDir ? name : null;
    if (page && !listed.includes(page)) problems.push(`${rel(meta)}: does not list ${page}`);
  }
}
const subdirs = (dir) =>
  existsSync(dir)
    ? readdirSync(dir)
        .map((n) => join(dir, n))
        .filter((p) => statSync(p).isDirectory())
        .flatMap((p) => [p, ...subdirs(p)])
    : [];
for (const dir of [docsDir, ...subdirs(docsDir)].filter((d) => !d.startsWith(join(docsDir, "assets")))) {
  if (existsSync(dir) && !existsSync(join(dir, "meta.json"))) problems.push(`${rel(dir)}: missing meta.json`);
}
const index = join(docsDir, "index.mdx");
if (existsSync(index) && !/\b(Available|Beta|In development|Planned)\b/.test(readFileSync(index, "utf8"))) {
  problems.push("docs/index.mdx: needs a status label (Available, Beta, In development, Planned)");
}

// 5. No em dashes.
const prose = [
  ...readmes,
  join(repoRoot, "CHANGELOG.md"),
  ...walk(docsDir, () => true),
  ...walk(join(repoRoot, "examples"), (p) => /\.(ts|py|md|mdx|ya?ml|json|toml)$/.test(p)),
];
for (const f of prose) {
  if (!existsSync(f)) continue;
  const lines = readFileSync(f, "utf8").split("\n");
  lines.forEach((l, k) => {
    if (l.includes(EM_DASH)) problems.push(`${rel(f)}:${k + 1}: contains an em dash`);
  });
}

// 7. docs/reference/errors.mdx lists exactly the hitl.* codes the sources use (TypeScript and Python).
{
  const codesIn = (dir, ext) =>
    new Set(
      walk(join(repoRoot, dir), (p) => p.endsWith(ext)).flatMap((f) =>
        [...readFileSync(f, "utf8").matchAll(/(?<![.\w])["'](hitl\.[a-z_]+)["']/g)].map((m) => m[1]),
      ),
    );
  const source = new Set([...codesIn("ts/src", ".ts"), ...codesIn("python/src", ".py")]);
  const errorsPage = join(docsDir, "reference", "errors.mdx");
  const documented = new Set(
    existsSync(errorsPage) ? [...readFileSync(errorsPage, "utf8").matchAll(/`(hitl\.[a-z_]+)`/g)].map((m) => m[1]) : [],
  );
  for (const c of source)
    if (!documented.has(c)) problems.push(`docs/reference/errors.mdx: ${c} is used in the sources but not documented`);
  for (const c of documented)
    if (!source.has(c)) problems.push(`docs/reference/errors.mdx: ${c} is documented but no source uses it`);
}

// 6. Both languages, and shared files identical.
const exampleDirs = (lang) => {
  const base = join(repoRoot, "examples", lang);
  return existsSync(base)
    ? readdirSync(base).filter(
        (n) => !n.startsWith(".") && n !== "node_modules" && statSync(join(base, n)).isDirectory(),
      )
    : [];
};
const have = { ts: new Set(exampleDirs("ts")), python: new Set(exampleDirs("python")) };
for (const [lang, other] of [
  ["ts", "python"],
  ["python", "ts"],
]) {
  for (const name of have[lang]) {
    if (have[other].has(name) || ONE_LANGUAGE[`${lang}/${name}`]) continue;
    problems.push(
      `examples/${lang}/${name} has no ${other} twin (add examples/${other}/${name} or list it in ONE_LANGUAGE)`,
    );
  }
}
for (const name of have.ts) {
  if (!have.python.has(name)) continue;
  const tsDir = join(repoRoot, "examples", "ts", name);
  const pyDir = join(repoRoot, "examples", "python", name);
  const shared = (dir) =>
    walk(dir, (p) => !/(^|\/)(main\.(ts|py)|package\.json)$/.test(rel(p)) && extname(p) !== ".pyc").map((p) =>
      relative(dir, p),
    );
  for (const f of shared(tsDir)) {
    const twin = join(pyDir, f);
    if (!existsSync(twin)) problems.push(`examples/ts/${name}/${f} has no copy in examples/python/${name}`);
    else if (readFileSync(twin, "utf8") !== readFileSync(join(tsDir, f), "utf8")) {
      problems.push(`examples/{ts,python}/${name}/${f} differ: both languages must run the same file`);
    }
  }
  for (const f of shared(pyDir)) {
    if (!existsSync(join(tsDir, f))) problems.push(`examples/python/${name}/${f} has no copy in examples/ts/${name}`);
  }
}

if (problems.length) {
  fail(`docs FAILED (${includes} includes, ${readmeBlocks} README blocks checked):`);
  for (const p of problems) fail(`  - ${p}`);
  process.exit(1);
}
log(
  `docs OK (${pages.length} pages, ${includes} includes and ${readmeBlocks} README blocks match their example regions, ${outputs} README outputs match a run)`,
);
