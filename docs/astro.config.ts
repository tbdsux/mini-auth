import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";

export default defineConfig({
  integrations: [
    starlight({
      title: "@tbdhdev/auth",
      social: [{ icon: "github", label: "Source", href: "https://github.com/tbdsux/mini-auth" }],
      sidebar: [
        { label: "Overview", link: "/" },
        { label: "Examples", slug: "examples" },
        "guides/database",
        { label: "Packages", items: [{ autogenerate: { directory: "packages" } }] },
      ],
    }),
  ],
});
