import { defineConfig } from "tsdown";

export default defineConfig({
  entry: { index: "src/index.ts", next: "src/next.ts" },
  // Web-standard APIs only, so the same build runs on Node, Deno, Bun and edge runtimes.
  platform: "neutral",
  target: "es2022",
  tsconfig: "tsconfig.lib.json",
  dts: true,
});
