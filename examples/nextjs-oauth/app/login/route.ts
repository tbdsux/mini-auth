import { github, oauthChecks } from "../../lib/auth";

export async function GET(request: Request) {
  const redirectUri = new URL("/callback", request.url).href;
  const { url, state, codeVerifier } = await github.authorize({ redirectUri });

  return new Response(null, {
    status: 302,
    headers: { location: url.href, "set-cookie": await oauthChecks.commit({ state, codeVerifier }) },
  });
}
