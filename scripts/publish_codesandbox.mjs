// Publish UniDrop to CodeSandbox via the no-auth "define" API.
// Creates a public static sandbox containing the full offline app + vendored dependencies.
// Usage: node publish_codesandbox.mjs
import { readdirSync, readFileSync } from "node:fs";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";

const DOWNLOAD_DIR = fileURLToPath(new URL("../download", import.meta.url));

function collectFiles(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) collectFiles(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

const files = {};
for (const full of collectFiles(DOWNLOAD_DIR)) {
  const rel = relative(DOWNLOAD_DIR, full).replace(/\\/g, "/");
  if (rel === "README.md" || /\.(woff2?|png|ico)$/i.test(rel)) continue;
  const target = rel === "unidrop.html" ? "index.html" : rel;
  files[target] = { content: readFileSync(full, "utf8") };
}

const res = await fetch("https://codesandbox.io/api/v1/sandboxes/define?json=1", {
  method: "POST",
  headers: { "Content-Type": "application/json", "User-Agent": "UniDropDeploy/1.0" },
  body: JSON.stringify({ files }),
});

console.log("HTTP", res.status);
const text = await res.text();
console.log(text.slice(0, 2000));

try {
  const data = JSON.parse(text);
  if (data.sandbox_id) {
    console.log("SANDBOX_ID=" + data.sandbox_id);
    console.log("PREVIEW_URL=https://" + data.sandbox_id + ".csb.app/");
    console.log("EDITOR_URL=https://codesandbox.io/s/" + data.sandbox_id);
  }
} catch {}
