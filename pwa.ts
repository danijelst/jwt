import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { Plugin } from "vite";

/** Writes `sw.js` after the build, with the list of all files to keep available offline. */
export function serviceWorker(): Plugin {
  let outDir = "";
  return {
    name: "service-worker",
    apply: "build",
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir);
    },
    writeBundle() {
      const files = readdirSync(outDir, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile() && entry.name !== "sw.js")
        .map((entry) => join(entry.parentPath, entry.name))
        .sort()
        .map((path) => ({
          url: path.slice(outDir.length + 1).replaceAll("\\", "/"),
          integrity: `sha256-${createHash("sha256").update(readFileSync(path)).digest("base64")}`,
        }));
      const list = JSON.stringify(files);
      const version = createHash("sha256").update(list).digest("hex").slice(0, 12);
      const source = readFileSync(new URL("./src/sw.js", import.meta.url), "utf8");
      writeFileSync(
        join(outDir, "sw.js"),
        source.replace("= __FILES__", () => `= ${list}`).replace('"__VERSION__"', `"${version}"`),
      );
    },
  };
}
