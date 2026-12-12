import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";

export default defineConfig({
  integrations: [
    starlight({
      title: "@tbdhdev/auth",
      social: [{ icon: "forgejo", label: "Source", href: "https://git.tbdh.app/tbdsux/mini-oauth" }],
      sidebar: [
        { label: "Overview", link: "/" },
        { label: "Examples", slug: "examples" },
        "guides/database",
        { label: "Packages", items: [{ autogenerate: { directory: "packages" } }] },
      ],
    }),
  ],
});
