// Recomputes exact SHA-256 CSP hashes of the inline <script type="module"> and <style>
// blocks in download/unidrop.html and stamps both download/unidrop.html and download/_headers.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const htmlPath = fileURLToPath(new URL("../download/unidrop.html", import.meta.url));
const headersPath = fileURLToPath(new URL("../download/_headers", import.meta.url));

const html = readFileSync(htmlPath, "utf8");
const sm = html.match(/<script type="module">([\s\S]*?)<\/script>/);
const cm = html.match(/<style>([\s\S]*?)<\/style>/);
if (!sm || !cm) throw new Error("Inline module script or style block not found");

const hashBlock = text => createHash("sha256").update(text.replace(/\r\n?/g, "\n"), "utf8").digest("base64");
const scriptHash = `'sha256-${hashBlock(sm[1])}'`;
const styleHash = `'sha256-${hashBlock(cm[1])}'`;

const newScriptSrc = `script-src ${scriptHash} 'self';`;
const newStyleSrc = `style-src ${styleHash} 'self';`;
const newConnectSrc = `connect-src 'self' wss:;`;

const rewriteCsp = txt => txt
  .replace(/script-src [^;]+;/, newScriptSrc)
  .replace(/style-src [^;]+;/, newStyleSrc)
  .replace(/connect-src [^;]+;/, newConnectSrc);

writeFileSync(htmlPath, rewriteCsp(html), "utf8");
writeFileSync(headersPath, rewriteCsp(readFileSync(headersPath, "utf8")), "utf8");

console.log("Updated CSP hashes:", { scriptHash, styleHash });
