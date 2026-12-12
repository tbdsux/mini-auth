// Runs inside workerd (Cloudflare's runtime) and calls the built library, so only web-standard APIs exist.
import { appleClientSecret } from "../dist/providers/apple.js";
import { GoogleClient } from "../dist/providers/google.js";

export default {
  async fetch(request) {
    const { action, ...input } = await request.json();

    try {
      if (action === "authorize") {
        const result = await new GoogleClient(input.client).authorize({ redirectUri: input.redirectUri });

        return Response.json({ ...result, url: result.url.href });
      }

      if (action === "callback") {
        const tokens = await new GoogleClient(input.client).callback(input.callback, input.checks);

        return Response.json({ claims: tokens.idTokenClaims });
      }

      if (action === "appleSecret") return Response.json({ jwt: await appleClientSecret(input)() });

      return Response.json({ error: `unknown action ${action}` }, { status: 400 });
    } catch (error) {
      return Response.json({ error: String(error) }, { status: 500 });
    }
  },
};
