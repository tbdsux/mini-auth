// Writes the docs pages from the repo's READMEs, so each README stays the one source.
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { posix } from "node:path";

const repo = "https://git.tbdh.app/tbdsux/mini-oauth/src/branch/main";
const root = new URL("../../", import.meta.url);
const out = new URL("../src/content/docs/", import.meta.url);

const packages = readdirSync(new URL("packages/", root)).filter((name) =>
  existsSync(new URL(`packages/${name}/README.md`, root)),
);

// `dir` is the README's folder in the repo; `slug` is its page.
const pages = [
  { dir: "", slug: "" },
  { dir: "examples", slug: "examples" },
  ...packages.map((name) => ({ dir: `packages/${name}`, slug: `packages/${name}`, label: name })),
];

rmSync(new URL("packages/", out), { recursive: true, force: true });
mkdirSync(new URL("packages/", out), { recursive: true });

for (const { dir, slug, label } of pages) {
  const [heading, ...body] = readFileSync(new URL(posix.join(dir, "README.md"), root), "utf8").split("\n");

  if (!heading.startsWith("# ")) throw new Error(`${dir || "."}/README.md must start with a "# " heading`);

  // A link to a folder with a page goes to that page; any other repo path goes to the source on the forge.
  // shortcut: also rewrites `](...)` inside code blocks, move to a remark plugin if a README's code has one.
  const markdown = body.join("\n").replaceAll(/\]\((?!https?:|#)([^)]+)\)/g, (_, href: string) => {
    const target = posix.join(dir, href);
    const page = pages.find((p) => p.dir === target);

    return `](${page ? `${posix.relative(`/${slug}`, `/${page.slug}`) || "."}/` : `${repo}/${target}`})`;
  });

  const frontmatter = [`title: ${JSON.stringify(heading.slice(2))}`];

  if (label) frontmatter.push(`sidebar: { label: ${JSON.stringify(label)} }`);

  writeFileSync(new URL(`${slug || "index"}.md`, out), `---\n${frontmatter.join("\n")}\n---\n${markdown}`);
}
