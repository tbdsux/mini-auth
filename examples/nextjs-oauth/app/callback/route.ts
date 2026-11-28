import { OAuth2Error } from "@tbdhdev/auth-oauth";
import { github, oauthChecks, type Session, session } from "../../lib/auth";

export async function GET(request: Request) {
  const checks = await oauthChecks.get(request);

  if (!checks) return new Response("Sign-in expired, start again", { status: 400 });

  try {
    const redirectUri = new URL("/callback", request.url).href;
    const tokens = await github.callback(request.url, { redirectUri, ...checks });
    const user = await github.getUser(tokens.accessToken);
    const data: Session = { login: user.login, name: user.name, avatarUrl: user.avatar_url };
    const response = new Response(null, { status: 302, headers: { location: "/" } });

    response.headers.append("set-cookie", oauthChecks.destroy());
    response.headers.append("set-cookie", await session.commit(data));

    return response;
  } catch (error) {
    // Denied consent, a bad state or a failed exchange.
    if (error instanceof OAuth2Error) {
      return new Response(`Sign-in failed: ${error.code}`, {
        status: 400,
        headers: { "set-cookie": oauthChecks.destroy() },
      });
    }

    throw error;
  }
}
