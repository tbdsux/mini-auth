import { createFileRoute, useRouter } from "@tanstack/react-router";
import { createServerFn } from "@tanstack/react-start";
import {
  generateRecoveryCodes,
  generateSecret,
  hashRecoveryCodes,
  otpauthUri,
  redeemRecoveryCode,
  verifyTotp,
} from "@tbdhdev/auth-otp";
import QRCode from "qrcode";
import { useState } from "react";
import { clearCookie, enrol, readCookie, session, users, writeCookie } from "../auth.server";

const MAX_FAILURES = 5;

const getUser = createServerFn().handler(() => readCookie(session));

const startEnrol = createServerFn({ method: "POST" })
  .validator((name: string) => String(name).trim())
  .handler(async ({ data: name }) => {
    if (!name || name.length > 64) throw new Error("Enter a name of 1 to 64 characters");

    if (users.has(name)) throw new Error("That name is taken");

    const secret = generateSecret();
    const qr = await QRCode.toDataURL(otpauthUri({ secret, issuer: "@tbdhdev/auth-otp example", account: name }));

    await writeCookie(enrol, { name, secret });

    return { qr, secret };
  });

const finishEnrol = createServerFn({ method: "POST" })
  .validator((code: string) => String(code).trim())
  .handler(async ({ data: code }) => {
    const pending = await readCookie(enrol);

    if (!pending) throw new Error("Setup expired, start again");

    const step = await verifyTotp(code, pending.secret);

    if (step === null) throw new Error("Wrong code, check your authenticator app's clock");

    // Shown once; only their hashes are kept, like passwords.
    const recoveryCodes = generateRecoveryCodes();
    const backupCodes = await hashRecoveryCodes(recoveryCodes);

    // Checked after the last await, right before saving, so two people can't both claim the name.
    if (users.has(pending.name)) throw new Error("That name is taken");

    users.set(pending.name, { secret: pending.secret, lastStep: step, backupCodes, failures: 0 });
    clearCookie(enrol);
    await writeCookie(session, { name: pending.name });

    return recoveryCodes;
  });

const signIn = createServerFn({ method: "POST" })
  .validator((input: { name: string; code: string }) => ({
    name: String(input.name).trim(),
    code: String(input.code).trim(),
  }))
  .handler(async ({ data: { name, code } }) => {
    const user = users.get(name);

    if (!user) throw new Error("Wrong name or code");

    // shortcut: a per-user count that only a successful sign-in resets; use a time-window rate limit per user and IP.
    if (user.failures >= MAX_FAILURES) throw new Error("Too many attempts");

    // Count the attempt before checking, so guesses sent in parallel can't all slip under the limit.
    user.failures++;

    let ok = false;

    if (code.includes("-")) {
      // A recovery code: save the codes left without it, so each works once.
      const before = user.backupCodes;
      const backupCodes = await redeemRecoveryCode(code, before);

      // Compare-and-swap: a parallel request may have used a code (maybe this one) while this one awaited.
      if (backupCodes !== null && user.backupCodes === before) {
        user.backupCodes = backupCodes;
        ok = true;
      }
    } else {
      const step = await verifyTotp(code, user.secret);

      // A step at or before the last accepted one is a replayed code.
      if (step !== null && step > user.lastStep) {
        user.lastStep = step;
        ok = true;
      }
    }

    if (!ok) throw new Error("Wrong name or code");

    user.failures = 0;
    await writeCookie(session, { name });
  });

const signOut = createServerFn({ method: "POST" }).handler(() => clearCookie(session));

export const Route = createFileRoute("/")({
  loader: () => getUser(),
  component: Home,
});

function Home() {
  const user = Route.useLoaderData();
  const router = useRouter();
  const [error, setError] = useState("");
  const [enrolment, setEnrolment] = useState<{ qr: string; secret: string }>();
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>();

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
        {recoveryCodes && (
          <>
            <p>Save these recovery codes. Each signs you in once if you lose your authenticator:</p>
            <pre>{recoveryCodes.join("\n")}</pre>
          </>
        )}
        <p>Signed in as {user.name}.</p>
        <button onClick={() => run(signOut)}>Sign out</button>
      </>
    );
  }

  if (enrolment) {
    return (
      <form
        action={(form) =>
          run(async () => {
            setRecoveryCodes(await finishEnrol({ data: String(form.get("code")) }));
            setEnrolment(undefined);
          })
        }
      >
        {error && <p role="alert">{error}</p>}
        <p>
          Scan this with an authenticator app, or type the secret{" "}
          <code className="font-mono break-all">{enrolment.secret}</code>
        </p>
        <img
          src={enrolment.qr}
          alt="QR code of the authenticator secret"
          width={200}
          height={200}
          className="mx-auto"
        />
        <label>
          Code <input name="code" inputMode="numeric" autoComplete="one-time-code" required autoFocus />
        </label>
        <button>Turn on two-factor sign-in</button>
      </form>
    );
  }

  return (
    <>
      {error && <p role="alert">{error}</p>}
      <form
        action={(form) =>
          run(() => signIn({ data: { name: String(form.get("name")), code: String(form.get("code")) } }))
        }
      >
        <h2>Sign in</h2>
        <label>
          Name <input name="name" required autoComplete="username" />
        </label>{" "}
        <label>
          Code or recovery code <input name="code" required autoComplete="one-time-code" />
        </label>{" "}
        <button>Sign in</button>
      </form>
      <form action={(form) => run(async () => setEnrolment(await startEnrol({ data: String(form.get("name")) })))}>
        <h2>Create an account</h2>
        <label>
          Name <input name="name" required maxLength={64} />
        </label>{" "}
        <button>Set up an authenticator</button>
      </form>
    </>
  );
}
