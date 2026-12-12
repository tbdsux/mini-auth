import { defineConfig } from "tsdown";

const providers = ["google", "github", "microsoft", "apple", "okta", "clerk", "cognito", "slack", "linear", "vercel"];

export default defineConfig({
  entry: {
    index: "src/index.ts",
    ...Object.fromEntries(providers.map((name) => [`providers/${name}`, `src/providers/${name}.ts`])),
  },
  // Web-standard APIs only, so the same build runs on Node, Deno, Bun and edge runtimes.
  platform: "neutral",
  target: "es2022",
  tsconfig: "tsconfig.lib.json",
  dts: true,
});
