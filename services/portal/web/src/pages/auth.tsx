import {
  applyActionCode,
  confirmPasswordReset,
  getMultiFactorResolver,
  multiFactor,
  MultiFactorError,
  MultiFactorResolver,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signOut,
  TotpMultiFactorGenerator,
  TotpSecret,
  verifyPasswordResetCode,
} from "firebase/auth";
import QRCode from "qrcode";
import { FormEvent, useEffect, useState } from "react";
import { auth, config } from "../firebase";
import { useSession } from "../session";

function friendly(e: unknown): string {
  const code = (e as { code?: string })?.code ?? "";
  const map: Record<string, string> = {
    "auth/invalid-credential": "Email or password is incorrect.",
    "auth/wrong-password": "Email or password is incorrect.",
    "auth/user-not-found": "Email or password is incorrect.",
    "auth/too-many-requests": "Too many attempts. Wait a few minutes and try again.",
    "auth/invalid-verification-code": "That code is not valid. Use the current 6-digit code from your authenticator app.",
    "auth/user-disabled": "This account is disabled. Contact your SOC administrator.",
    "auth/requires-recent-login": "Please sign in again, then set up two-step verification.",
    "auth/network-request-failed": "Network error. Check your connection.",
    "auth/expired-action-code": "This link has expired. Ask your administrator for a new one, or use “Forgot password?”.",
    "auth/invalid-action-code": "This link is invalid or was already used. Use “Forgot password?” to get a new one.",
    "auth/weak-password": "Choose a stronger password.",
  };
  return map[code] ?? (e instanceof Error ? e.message : "Something went wrong.");
}

function Brand() {
  const cfg = config();
  return (
    <div className="auth-brand">
      <img src="/favicon.svg" alt="" width={40} height={40} />
      <div>
        <div className="auth-title">SOC portal</div>
        <div className="muted">{cfg.customer} · SecurityOperationCenterFirst</div>
      </div>
    </div>
  );
}

export function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [resolver, setResolver] = useState<MultiFactorResolver | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await signInWithEmailAndPassword(auth(), email.trim(), password);
    } catch (err) {
      if ((err as { code?: string }).code === "auth/multi-factor-auth-required") {
        setResolver(getMultiFactorResolver(auth(), err as MultiFactorError));
      } else setError(friendly(err));
    } finally {
      setBusy(false);
    }
  }

  async function verify(e: FormEvent) {
    e.preventDefault();
    if (!resolver) return;
    const hint = resolver.hints.find((h) => h.factorId === TotpMultiFactorGenerator.FACTOR_ID);
    if (!hint) return setError("No authenticator app is enrolled for this account. Contact your administrator.");
    setBusy(true);
    setError("");
    try {
      await resolver.resolveSignIn(TotpMultiFactorGenerator.assertionForSignIn(hint.uid, code.replace(/\s/g, "")));
    } catch (err) {
      setError(friendly(err));
    } finally {
      setBusy(false);
    }
  }

  async function forgot() {
    if (!email.trim()) return setError("Enter your email first.");
    setError("");
    try {
      await sendPasswordResetEmail(auth(), email.trim(), { url: `${location.origin}/login` });
    } catch {
      /* do not reveal whether the account exists */
    }
    setInfo("If this email has an account, a password reset link is on its way.");
  }

  return (
    <div className="auth-page">
      <div className="auth-card">
        <Brand />
        {!resolver ? (
          <form onSubmit={submit}>
            <label>
              Work email
              <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
            </label>
            <label>
              Password
              <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </label>
            {error && <div className="error">{error}</div>}
            {info && <div className="info">{info}</div>}
            <button className="btn primary block" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </button>
            <button type="button" className="btn link" onClick={forgot}>
              Forgot password?
            </button>
          </form>
        ) : (
          <form onSubmit={verify}>
            <p>Enter the 6-digit code from your authenticator app.</p>
            <label>
              Verification code
              <input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" required value={code} onChange={(e) => setCode(e.target.value)} autoFocus />
            </label>
            {error && <div className="error">{error}</div>}
            <button className="btn primary block" disabled={busy}>
              {busy ? "Verifying…" : "Verify"}
            </button>
            <button type="button" className="btn link" onClick={() => setResolver(null)}>
              Back
            </button>
          </form>
        )}
        <p className="fineprint">Access is restricted to authorised personnel. Activity is logged.</p>
      </div>
    </div>
  );
}

export function MfaEnroll() {
  const { state, refresh } = useSession();
  const [secret, setSecret] = useState<TotpSecret | null>(null);
  const [qr, setQr] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const user = state.kind === "needs_mfa" ? state.user : null;

  useEffect(() => {
    if (!user) return;
    (async () => {
      try {
        const session = await multiFactor(user).getSession();
        const s = await TotpMultiFactorGenerator.generateSecret(session);
        setSecret(s);
        setQr(await QRCode.toDataURL(s.generateQrCodeUrl(user.email ?? "analyst", `SOC ${config().customer}`), { margin: 1, width: 220 }));
      } catch (e) {
        setError(friendly(e));
      }
    })();
  }, [user]);

  async function enroll(e: FormEvent) {
    e.preventDefault();
    if (!user || !secret) return;
    setBusy(true);
    setError("");
    try {
      await multiFactor(user).enroll(TotpMultiFactorGenerator.assertionForEnrollment(secret, code.replace(/\s/g, "")), "Authenticator app");
      // A second-factor session starts at the next sign-in.
      await signOut(auth());
    } catch (err) {
      setError(friendly(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-page">
      <div className="auth-card wide">
        <Brand />
        <h2>Set up two-step verification</h2>
        <ol className="steps">
          <li>Open an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password…).</li>
          <li>Scan this QR code, or enter the key manually.</li>
          <li>Type the 6-digit code it shows. You will then sign in again.</li>
        </ol>
        {qr ? <img className="qr" src={qr} alt="Authenticator QR code" /> : !error && <p className="muted">Preparing…</p>}
        {secret && (
          <p className="mono small">
            Key: <code>{secret.secretKey}</code>
          </p>
        )}
        <form onSubmit={enroll}>
          <label>
            Verification code
            <input inputMode="numeric" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} />
          </label>
          {error && <div className="error">{error}</div>}
          <button className="btn primary block" disabled={busy || !secret}>
            {busy ? "Saving…" : "Turn on two-step verification"}
          </button>
          <button type="button" className="btn link" onClick={() => void refresh()}>
            I already set it up
          </button>
          <button type="button" className="btn link" onClick={() => void signOut(auth())}>
            Sign out
          </button>
        </form>
      </div>
    </div>
  );
}

/**
 * Email action handler (password set/reset, email verification) on the portal's own origin, so the
 * browser API key stays restricted to this domain and users never leave the portal.
 */
export function AuthAction() {
  const params = new URLSearchParams(location.search);
  const mode = params.get("mode");
  const code = params.get("oobCode") ?? "";
  const [email, setEmail] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (mode === "resetPassword") {
      verifyPasswordResetCode(auth(), code).then(setEmail, (e) => setError(friendly(e)));
    } else if (mode === "verifyEmail" || mode === "recoverEmail") {
      applyActionCode(auth(), code).then(() => setDone(true), (e) => setError(friendly(e)));
    } else {
      setError("Unsupported link.");
    }
  }, [mode, code]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (password.length < 12) return setError("Use at least 12 characters.");
    if (password !== confirm) return setError("The two passwords do not match.");
    setBusy(true);
    try {
      await confirmPasswordReset(auth(), code, password);
      setDone(true);
    } catch (err) {
      setError(friendly(err));
    } finally {
      setBusy(false);
    }
  }

  const toLogin = () => {
    history.replaceState(null, "", "/");
    location.reload();
  };

  return (
    <div className="auth-page">
      <div className="auth-card">
        <Brand />
        {done ? (
          <>
            <h2>{mode === "resetPassword" ? "Password set" : "Done"}</h2>
            <p>{mode === "resetPassword" ? "Sign in with your new password. You will then set up two-step verification." : "Your email is confirmed."}</p>
            <button className="btn primary block" onClick={toLogin}>
              Continue to sign in
            </button>
          </>
        ) : mode === "resetPassword" && email ? (
          <form onSubmit={submit}>
            <h2>Set your password</h2>
            <p className="muted">{email}</p>
            <input type="email" autoComplete="username" value={email} readOnly hidden />
            <label>
              New password (at least 12 characters)
              <input type="password" autoComplete="new-password" required minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
            </label>
            <label>
              Confirm password
              <input type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </label>
            {error && <div className="error">{error}</div>}
            <button className="btn primary block" disabled={busy}>
              {busy ? "Saving…" : "Set password"}
            </button>
          </form>
        ) : error ? (
          <>
            <div className="error">{error}</div>
            <button className="btn block" onClick={toLogin}>
              Go to sign in
            </button>
          </>
        ) : (
          <p className="muted">Checking link…</p>
        )}
      </div>
    </div>
  );
}

export function NoAccess({ message }: { message: string }) {
  return (
    <div className="auth-page">
      <div className="auth-card">
        <Brand />
        <h2>No access</h2>
        <p>{message}</p>
        <p className="muted">Ask a SOC administrator for your organisation to invite you.</p>
        <button className="btn" onClick={() => void signOut(auth())}>
          Sign out
        </button>
      </div>
    </div>
  );
}
