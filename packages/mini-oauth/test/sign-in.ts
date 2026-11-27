// Test helper: plays the user on an emulate.dev account picker.
import assert from "node:assert/strict";

export const redirectUri = "http://localhost:3000/callback";

/**
 * Plays the user on the emulator's account picker: submits `user`'s form and returns what reaches
 * the app, either the redirect URL or, for `response_mode=form_post`, the posted form body.
 */
export async function signInAs(authorizeUrl: URL, user: string): Promise<string | URLSearchParams> {
  const page = await (await fetch(authorizeUrl)).text();
  // Pickers name a user by a hidden field or only by the text on its button.
  const form = forms(page).find((f) => f.html.includes(`value="${user}"`) || f.html.includes(`>${user}<`));

  if (!form) assert.fail(`sign-in page has no option for ${user}:\n${page.slice(0, 500)}`);

  const res = await fetch(new URL(form.action, authorizeUrl), {
    method: "POST",
    body: form.fields,
    redirect: "manual",
  });
  const location = res.headers.get("location");

  if (location?.startsWith(redirectUri)) return location;

  const post = forms(await res.text()).find((f) => f.action.startsWith(redirectUri));

  if (!post) assert.fail(`expected a redirect or form post to the app, got ${res.status} ${location}`);

  return post.fields;
}

function forms(page: string) {
  return (page.match(/<form[\s\S]*?<\/form>/g) ?? []).map((html) => ({
    html,
    action: unescapeHtml(html.match(/action="([^"]+)"/)?.[1] ?? ""),
    fields: new URLSearchParams(
      [...html.matchAll(/name="([^"]+)" value="([^"]*)"/g)].map(([, name = "", value = ""]) => [
        name,
        unescapeHtml(value),
      ]),
    ),
  }));
}

function unescapeHtml(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}
