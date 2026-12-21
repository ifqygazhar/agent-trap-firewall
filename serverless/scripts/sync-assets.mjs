import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const assetsDir = resolve(__dirname, "../../assets");
const outFile = resolve(__dirname, "../core/assets.ts");

const tetris = readFileSync(resolve(assetsDir, "tetris.html"), "utf8");
const fakeAdmin = readFileSync(resolve(assetsDir, "fake-admin.html"), "utf8");
const labyrinth = readFileSync(resolve(assetsDir, "labyrinth.html"), "utf8");

const content = `// Auto-generated from ../../assets/*.html via \`npm run sync-assets\`.
// Do not edit directly; update the HTML files in /assets and re-run sync-assets.

export const TETRIS_HTML = ${JSON.stringify(tetris)};

export const FAKE_ADMIN_HTML = ${JSON.stringify(fakeAdmin)};

export const LABYRINTH_HTML = ${JSON.stringify(labyrinth)};
`;

writeFileSync(outFile, content, "utf8");
console.log("Synced decoy HTML assets to serverless/core/assets.ts");
