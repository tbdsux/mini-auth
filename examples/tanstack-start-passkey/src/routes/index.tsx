import { createFileRoute, useRouter } from "@tanstack/react-router";
import { createServerFn } from "@tanstack/react-start";
import {
  type AuthenticationResponse,
  authenticationOptions,
  type RegistrationResponse,
  registrationOptions,
  verifyAuthentication,
  verifyRegistration,
} from "@tbdhdev/auth-passkey";
import { useState } from "react";
import {
  clearCookie,
  openChallenges,
  ORIGIN,
  passkeys,
  readCookie,
  registrationChallenge,
  rpId,
  session,
  signInChallenge,
  writeCookie,
} from "../auth.server";

const getUser = createServerFn().handler(() => readCookie(session));

// shortcut: the name is the account, so it must be unique; a real app keys sessions by user id and treats names as labels.
function nameTaken(name: string) {
  return [...passkeys.values()].some((passkey) => passkey.name === name);
}

const startRegistration = createServerFn({ method: "POST" })
  .validator((name: string) => String(name).trim())
  .handler(async ({ data: name }) => {
    if (!name || name.length > 64) throw new Error("Enter a name of 1 to 64 characters");

    if (nameTaken(name)) throw new Error("That name is taken");

    const userId = crypto.randomUUID();
    const options = registrationOptions({ rpId, rpName: "@tbdhdev/auth-passkey example", user: { id: userId, name } });

    openChallenges.add(options.challenge);
    await writeCookie(registrationChallenge, { challenge: options.challenge, userId, name });

    return options;
  });

const finishRegistration = createServerFn({ method: "POST" })
  .validator((response: RegistrationResponse) => response)
  .handler(async ({ data }) => {
    const pending = await readCookie(registrationChallenge);

    clearCookie(registrationChallenge);

    if (!pending || !openChallenges.delete(pending.challenge)) throw new Error("Registration expired, try again");

    const { passkey } = await verifyRegistration(data, { challenge: pending.challenge, origin: ORIGIN, rpId });

    // Checked after the last await, right before saving, so two people can't both claim the name.
    if (nameTaken(pending.name)) throw new Error("That name is taken");

    // Stands in for a unique index: anyone can send another user's credential id, and must not replace their passkey.
    if (passkeys.has(passkey.credentialID)) throw new Error("That passkey is already registered");

    passkeys.set(passkey.credentialID, { ...passkey, userId: pending.userId, name: pending.name });
    await writeCookie(session, { name: pending.name });
  });

const startSignIn = createServerFn({ method: "POST" }).handler(async () => {
  // No allowCredentials: the browser offers any passkey the user has for this site.
  const options = authenticationOptions({ rpId });

  openChallenges.add(options.challenge);
  await writeCookie(signInChallenge, { challenge: options.challenge });

  return options;
});

const finishSignIn = createServerFn({ method: "POST" })
  .validator((response: AuthenticationResponse) => response)
  .handler(async ({ data }) => {
    const pending = await readCookie(signInChallenge);
    const passkey = passkeys.get(data?.id);

    clearCookie(signInChallenge);

    if (!pending || !openChallenges.delete(pending.challenge) || !passkey) {
      throw new Error("Unknown passkey or expired sign-in, try again");
    }

    passkey.counter = await verifyAuthentication(data, { challenge: pending.challenge, origin: ORIGIN, rpId }, passkey);
    await writeCookie(session, { name: passkey.name });
  });

const signOut = createServerFn({ method: "POST" }).handler(() => clearCookie(session));

// Browser side: the authenticator signs the server's challenge, and the result goes back as JSON.
async function register(form: FormData) {
  const options = await startRegistration({ data: String(form.get("name")) });
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
  });

  await finishRegistration({ data: (credential as PublicKeyCredential).toJSON() as RegistrationResponseJSON });
}

async function signIn() {
  const options = await startSignIn();
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });

  await finishSignIn({ data: (credential as PublicKeyCredential).toJSON() as AuthenticationResponseJSON });
}

export const Route = createFileRoute("/")({
  loader: () => getUser(),
  component: Home,
});

function Home() {
  const user = Route.useLoaderData();
  const router = useRouter();
  const [error, setError] = useState("");

  async function run(action: () => Promise<unknown>) {
    setError("");

    try {
      await action();
      await router.invalidate();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
  }

  if (user) {
    return (
      <>
        <p>Signed in as {user.name}.</p>
        <button onClick={() => run(signOut)}>Sign out</button>
      </>
    );
  }

  return (
    <>
      {error && <p role="alert">{error}</p>}
      <form action={(form) => run(() => register(form))}>
        <label>
          Name <input name="name" required maxLength={64} autoComplete="username webauthn" />
        </label>{" "}
        <button>Create a passkey</button>
      </form>
      <div className="space-y-3 border-t border-slate-200 pt-6">
        <p className="text-sm text-slate-600">Already have a passkey?</p>
        <button onClick={() => run(signIn)}>Sign in with a passkey</button>
      </div>
    </>
  );
}
