// Publish UniDrop to CodeSandbox via the no-auth "define" API.
// Creates a public static sandbox containing the app; preview URL: https://<id>.csb.app/
// Usage: node publish_codesandbox.mjs
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const APP = fileURLToPath(new URL("../download/unidrop.html", import.meta.url));
const html = readFileSync(APP, "utf8");

// Static template: index.html at the root, no package.json -> CSB "static" sandbox.
const payload = {
  files: {
    "index.html": { content: html },
  },
};

const res = await fetch("https://codesandbox.io/api/v1/sandboxes/define?json=1", {
  method: "POST",
  headers: { "Content-Type": "application/json", "User-Agent": "UniDropDeploy/1.0" },
  body: JSON.stringify(payload),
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
