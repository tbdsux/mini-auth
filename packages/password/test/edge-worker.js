// Runs inside workerd (Cloudflare's runtime) and calls the built library, so only web-standard APIs exist.
import { hash, verify } from "../dist/index.js";

export default {
  async fetch(request) {
    const { action, password, stored, options } = await request.json();

    try {
      if (action === "hash") return Response.json({ stored: await hash(password, options) });

      if (action === "verify") return Response.json({ ok: await verify(password, stored) });

      return Response.json({ error: `unknown action ${action}` }, { status: 400 });
    } catch (error) {
      return Response.json({ error: String(error) }, { status: 500 });
    }
  },
};
