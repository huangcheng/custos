import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, setCsrf, setCsrf as rememberCsrf } from "../api";
import { Button, Notice, TextField } from "../components/Field";
import { IconPasskey } from "../components/icons";
import { LoginInputError, loginPayload, serverErrorMessage, setupPayload } from "../login";
import type { AuthStatus } from "../types";
import {
  decodeRequestOptions,
  encodeAssertion,
  type PublicKeyCredentialRequestOptionsJSON,
} from "../webauthn";

type Props = {
  status: AuthStatus;
  onAuthenticated: () => void | Promise<void>;
};

type TurnstileWindow = Window & {
  turnstile?: {
    render: (
      el: HTMLElement,
      opts: {
        sitekey: string;
        callback: (token: string) => void;
        "expired-callback"?: () => void;
        "error-callback"?: (code?: unknown) => void;
        "before-interactive-callback"?: () => void;
        "after-interactive-callback"?: () => void;
        size?: "normal" | "flexible" | "compact";
        execution?: "render" | "execute";
        appearance?: "always" | "execute" | "interaction-only";
        theme?: "light" | "dark" | "auto";
        language?: string;
      },
    ) => string;
    /** Tears a rendered widget down through the API (its iframe state is
     *  otherwise only dropped with its container). */
    remove?: (widgetId?: string) => void;
  };
};

// Cloudflare's script is injected only when a sitekey is configured: an
// unconfigured deployment never phones home to a third party (§5).
// Cloudflare's challenge can be slow (10-30s) or stall on VPN/datacenter
// exits. Past this many milliseconds without a token the form says so (as a
// warning, not a failure) and offers a retry; the notice clears itself once a
// token lands. Only the non-interactive "Verifying…" state is timed — a human
// ticking a checkbox suspends the watchdog (before-interactive-callback).
const STALL_TIMEOUT_MS = 20000;
type TurnstileFailure = null | "load" | "verify" | "stall";

function turnstileFailureText(failure: TurnstileFailure, errorCode: string): string {
  switch (failure) {
    case "load":
      return "Could not load the human-verification widget (challenges.cloudflare.com). Check your network or content blocker, then retry.";
    case "stall":
      return `Still verifying after ${STALL_TIMEOUT_MS / 1000} seconds — Cloudflare’s check can be slow or stall on VPN/datacenter networks. Retry, or switch network.`;
    case "verify":
      return `Human verification failed${errorCode ? ` (${errorCode})` : ""}. Retry.`;
    default:
      return "";
  }
}

// The api.js script: at most one request in flight at a time (a retry must not
// stack scripts whose late onload would render into detached nodes). A request
// that neither loads nor errors is released after its own window so Retry
// asks again instead of waiting on a promise that never settles — and only
// that request may release itself (a stale timer from an abandoned attempt
// must not release a newer one).
let turnstileLoader: Promise<void> | null = null;
let turnstileLoaderSeq = 0;
// the script load gets its own budget: it is not the challenge-verification
// stall, even though both happen to be twenty seconds
const LOAD_TIMEOUT_MS = 20_000;
function loadTurnstile(): Promise<void> {
  if ((window as TurnstileWindow).turnstile) return Promise.resolve();
  if (!turnstileLoader) {
    const seq = ++turnstileLoaderSeq;
    turnstileLoader = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js";
      script.async = true;
      let timer: number | null = null;
      const release = () => {
        if (timer !== null) window.clearTimeout(timer);
        if (turnstileLoaderSeq === seq) turnstileLoader = null;
      };
      script.onerror = () => {
        release();
        reject(new Error("turnstile script failed to load"));
      };
      script.onload = () => {
        if ((window as TurnstileWindow).turnstile) {
          release();
          resolve();
        } else {
          // a proxy answering 200 with HTML, a captive portal, an extension
          // that strips the script: loaded, but no API
          release();
          reject(new Error("turnstile script loaded without the API"));
        }
      };
      timer = window.setTimeout(() => {
        if (!(window as TurnstileWindow).turnstile) {
          release();
          reject(new Error("turnstile script did not load in time"));
        }
      }, LOAD_TIMEOUT_MS);
      document.head.append(script);
    });
  }
  return turnstileLoader;
}

function useTurnstile(sitekey: string | null) {
  const [token, setToken] = useState("");
  const observers = useRef<ResizeObserver | null>(null);
  // Why the widget is not producing a token: the script never loaded (blocked
  // network, content blocker, a proxy answering 200 with HTML, a blackholed
  // connection), Cloudflare reported an error, or the challenge stalled.
  // Surfaced so the operator sees the cause instead of a silent "token
  // required" on submit.
  const [failure, setFailure] = useState<TurnstileFailure>(null);
  const [errorCode, setErrorCode] = useState("");
  const stallTimer = useRef<number | null>(null);
  // read by the watchdog without subscribing to token state
  const tokenRef = useRef("");
  const mounted = useRef(true);
  const clearStall = useCallback(() => {
    if (stallTimer.current !== null) {
      window.clearTimeout(stallTimer.current);
      stallTimer.current = null;
    }
  }, []);
  const widgetId = useRef<string | null>(null);
  // a rendered widget is torn down through the API: React detaches the ref
  // on unmount and on every epoch remount, and the old iframe's state would
  // otherwise only be dropped with its container
  const teardownWidget = useCallback(() => {
    if (widgetId.current !== null) {
      (window as TurnstileWindow).turnstile?.remove?.(widgetId.current);
      widgetId.current = null;
    }
  }, []);
  useEffect(() => {
    mounted.current = true;
    return () => {
      // the script's onload / the widget's callbacks can still fire after the
      // screen unmounts (login succeeded mid-challenge): nothing may arm a
      // timer afterwards. The widget itself is torn down by the ref detach
      // (attach(null)) on a real unmount — not here, where StrictMode replays
      // the effect without re-attaching the ref.
      mounted.current = false;
      clearStall();
      observers.current?.disconnect();
      observers.current = null;
    };
  }, [clearStall]);
  const armStall = useCallback(() => {
    if (!mounted.current) return;
    clearStall();
    stallTimer.current = window.setTimeout(() => {
      stallTimer.current = null;
      if (mounted.current && !tokenRef.current) setFailure("stall");
    }, STALL_TIMEOUT_MS);
  }, [clearStall]);
  const attach = useCallback(
    (node: HTMLDivElement | null) => {
      if (!node) {
        clearStall();
        teardownWidget();
        observers.current?.disconnect();
        observers.current = null;
        return;
      }
      if (!sitekey) return;
      const w = window as TurnstileWindow;
      const render = () => {
        // a late script load after the container was remounted: nothing to do
        if (!mounted.current || !node.isConnected || !w.turnstile) return;
        try {
          teardownWidget();
          node.replaceChildren();
          // The stock widget is a 300×65 box in the browser's locale. The
          // console is English and its form is always light, so the widget
          // matches both and spans the form like every other control. It is
          // visible on purpose (appearance "always"): the operator asked to
          // see the human-verification step, and a silent widget reads as "off".
          setFailure(null);
          setErrorCode("");
          widgetId.current = w.turnstile.render(node, {
            sitekey,
            callback: (t) => {
              clearStall();
              tokenRef.current = t;
              setFailure(null);
              setErrorCode("");
              setToken(t);
            },
            // a response lives ~5 minutes and this form can outlive it (password,
            // then a TOTP code): never keep a dead token that the server would
            // reject — a rejected submit costs a lockout row on valid credentials.
            // The re-verification can stall like the first run, so re-arm.
            "expired-callback": () => {
              tokenRef.current = "";
              setToken("");
              armStall();
            },
            "error-callback": (code?: unknown) => {
              clearStall();
              tokenRef.current = "";
              setToken("");
              setFailure("verify");
              setErrorCode(code === undefined ? "" : String(code));
            },
            // a checkbox waiting for a human is not a stall: suspend the
            // watchdog while the operator can act, re-arm once they have
            "before-interactive-callback": clearStall,
            "after-interactive-callback": armStall,
            size: "flexible",
            appearance: "always",
            theme: "light",
            language: "en",
          });
          armStall();
        } catch (err) {
          // a throwing render (bad sitekey, zero-size container) must not
          // escape the ref callback and leave the form silently dead
          console.error("turnstile render failed", err);
          clearStall();
          setFailure("verify");
          setErrorCode("widget could not start");
          return;
        }
        // The host mirrors its own height: the submit button sits 12px under a
        // visible widget (the widget is never hidden — hiding a Turnstile
        // container risks the "inconsistent visibility" error when it later
        // needs to show a challenge).
        const sync = () => {
          node.classList.toggle("challenging", node.getBoundingClientRect().height > 0);
        };
        observers.current?.disconnect();
        observers.current = new ResizeObserver(sync);
        observers.current.observe(node);
        sync();
      };
      if (w.turnstile) {
        render();
        return;
      }
      // a hanging load (blackholed connection) fires neither onload nor
      // onerror: the watchdog is armed before the script is requested so the
      // form still explains itself
      armStall();
      loadTurnstile()
        .then(() => render())
        .catch(() => {
          if (!mounted.current) return;
          clearStall();
          setFailure("load");
        });
    },
    [sitekey, armStall, clearStall, teardownWidget],
  );
  // A widget response is single-use. Bumping `epoch` remounts the container,
  // which re-invokes the ref callback and renders a fresh widget — clearing
  // state alone would leave the spent token gone with no widget to replace it.
  const [epoch, setEpoch] = useState(0);
  const reset = useCallback(() => {
    clearStall();
    tokenRef.current = "";
    setToken("");
    setFailure(null);
    setErrorCode("");
    setEpoch((prev) => prev + 1);
  }, [clearStall]);
  return { token, attach, reset, epoch, failure, errorCode };
}

export function Login({ status, onAuthenticated }: Props) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [second, setSecond] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  // TOTP-enabled accounts sign in in two steps: credentials, then the
  // verification-code page (where the recovery fallback lives). The advance
  // is client-side — a password-only POST would just burn a 401/lockout row.
  const [step, setStep] = useState<"credentials" | "code">("credentials");
  const [setupCode, setSetupCode] = useState("");
  const [setupDone, setSetupDone] = useState(false);
  const setup = status.setup_required && !setupDone;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const turnstile = useTurnstile(status.turnstile_sitekey);
  // Every POST in this form (login, passkey assert/verify) must carry a widget
  // response when a sitekey is configured. The widget is mounted on the code
  // step and on the credentials step whenever that step can POST (password-only
  // or passkey sign-in). One predicate feeds both the gate and the JSX so they
  // cannot drift into "disabled with nothing to solve".
  const widgetOnCredentialsStep = !setup && (!status.totp_required || status.passkey_available);
  const widgetMounted = step === "code" || widgetOnCredentialsStep;
  // The TOTP credentials step's button is a client-side "Continue" that POSTs
  // nothing and resets the widget: it must not wait for (and waste) a token.
  const advancing = !setup && status.totp_required && step === "credentials";
  // any POST (login, passkey assert/verify) without a widget response is refused
  const widgetResponseMissing = Boolean(status.turnstile_sitekey) && widgetMounted && !turnstile.token;
  // only the submit button gets the Continue exemption; the passkey button POSTs
  const gated = widgetResponseMissing && !advancing;

  const submit = useCallback(async () => {
    // Enter submits the form even with a disabled default button: the gate must
    // hold here too, or a token-less POST answers "turnstile token required"
    if (gated) return;
    if (!setup && status.totp_required && step === "credentials") {
      if (!username.trim() || !password) {
        setError("Enter your username and password first.");
        return;
      }
      setStep("code");
      setError("");
      // the code step remounts the widget: never submit a token solved on
      // the credentials page after the step changed
      turnstile.reset();
      return;
    }
    if (!setup && !second.trim() && (step === "code" || useRecovery)) {
      setError(useRecovery ? "Enter a recovery code." : "Enter your authenticator code.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      if (setup) {
        // Setup creates the account but NO session (server returns
        // {"setup": "complete"}); fall through to the sign-in form.
        await api("POST", "/api/auth/setup", setupPayload(username, password, setupCode));
        setSetupDone(true);
        setPassword("");
        setSetupCode("");
        return;
      }
      const factor: { totp?: string; recoveryCode?: string } = {};
      if (useRecovery) factor.recoveryCode = second.trim();
      else if (status.totp_required) factor.totp = second.trim();
      const payload = loginPayload({
        username,
        password,
        ...factor,
        ...(turnstile.token ? { turnstile: turnstile.token } : {}),
      });
      const data = await api<{ csrf_token: string }>("POST", "/api/auth/login", payload);
      setCsrf(data.csrf_token);
      await onAuthenticated();
    } catch (err) {
      if (err instanceof LoginInputError) setError(err.message);
      else if (err instanceof ApiError) setError(serverErrorMessage(err));
      else setError("login failed");
      // a rejected TOTP code can never become valid (window passed): clear
      // it so a second Enter cannot burn another lockout row on a stale value
      if (step === "code" && !useRecovery) setSecond("");
      // a Turnstile token is single-use server-side: drop the spent one so the
      // next attempt submits a fresh widget response instead of a dead token
      turnstile.reset();
    } finally {
      setBusy(false);
    }
  }, [
    setup,
    step,
    username,
    password,
    setupCode,
    useRecovery,
    second,
    status.totp_required,
    turnstile.token,
    turnstile.reset,
    onAuthenticated,
    gated,
  ]);

  const passkey = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      // The server returns the WebAuthn options object at the TOP level
      // (options_to_json_dict), not wrapped in {publicKey}.
      const options = await api<PublicKeyCredentialRequestOptionsJSON>(
        "POST",
        "/api/auth/passkeys/assert/options",
        {},
      );
      const assertion = (await navigator.credentials.get({
        publicKey: decodeRequestOptions(options),
      })) as PublicKeyCredential | null;
      if (!assertion) throw new Error("passkey cancelled");
      const body = {
        ...encodeAssertion(assertion),
        ...(turnstile.token ? { turnstile: turnstile.token } : {}),
      };
      const data = await api<{ csrf_token: string }>(
        "POST",
        "/api/auth/passkeys/assert/verify",
        body,
      );
      rememberCsrf(data.csrf_token);
      await onAuthenticated();
    } catch (err) {
      setError(err instanceof ApiError ? serverErrorMessage(err) : "passkey login failed");
      // the widget response is single-use and the server checks it on
      // assert/verify: drop the spent token so a retry has a fresh one
      turnstile.reset();
    } finally {
      setBusy(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reset is stable
  }, [turnstile.token, onAuthenticated, ]);

  let title = "Sign in";
  let subtitle = "Operator credentials only.";
  if (setup) {
    title = "First-run setup";
    subtitle = "Paste the setup code from the server's data directory.";
  } else if (step === "code") {
    title = "Verification code";
    subtitle = `Second factor for ${username}.`;
  }
  let submitLabel = "Sign in";
  if (setup) {
    submitLabel = "Create account";
  } else if (status.totp_required && step === "credentials") {
    // nothing has been verified yet: this button only advances to the code step
    submitLabel = "Continue";
  }

  // the widget mounts wherever a POST can originate: the code step for TOTP,
  // the credentials step for password-only and passkey logins (assert/verify
  // also needs the token). Both branches render this same element, so they
  // cannot drift. A blocked script or a Cloudflare error gets a visible notice
  // with a retry — never a silent form that cannot sign in.
  const turnstileNotice = turnstile.failure ? (
    <Notice kind={turnstile.failure === "stall" ? "warn" : "error"}>
      {turnstileFailureText(turnstile.failure, turnstile.errorCode)}{" "}
      <Button label="Retry verification" variant="ghost" onClick={turnstile.reset} />
    </Notice>
  ) : null;
  const turnstileHost = status.turnstile_sitekey ? (
    <>
      {turnstileNotice}
      <div key={turnstile.epoch} ref={turnstile.attach} className="turnstile-host" />
    </>
  ) : null;
  // why the submit is disabled: the human-verification check is still running
  // (a failure shows its own notice instead). One element for both steps.
  const turnstileWaiting =
    gated && !turnstile.failure ? (
      <p className="auth-waiting" role="status">Verifying you are human…</p>
    ) : null;

  return (
    <div className="auth">
      <div className="auth-brand">
        <div className="brand">
          <img className="brand-mark" src="/icon.png" alt="" width={44} height={44} />
          <span className="brand-text">
            <span className="brand-name">Custos</span>
          </span>
        </div>
        <div className="auth-copy">
          <p className="auth-eyebrow">Operator console</p>
          <h1>Credentials your agents can actually reach.</h1>
          <p>
            Named multi-field items, encrypted at rest, scoped to the keys you
            issue. Sign in to manage what agents may read.
          </p>
        </div>
        <p className="auth-foot">AES-256-GCM at rest · scoped agent keys · audit log</p>
      </div>
      <div className="auth-form-wrap">
        <form
          className="auth-form"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <div>
            <h2 className="auth-title">{title}</h2>
            <p className="auth-lede">{subtitle}</p>
          </div>
          {error ? <Notice kind="error">{error}</Notice> : null}
          {setupDone ? (
            <Notice kind="ok">
              Account created. Sign in below with the password you just set.
            </Notice>
          ) : null}
          {!setup && step === "code" ? (
            <Fragment key="code">
              <TextField
                label={useRecovery ? "Recovery code" : "Authenticator code"}
                name="otp"
                value={second}
                onChange={setSecond}
                inputMode={useRecovery ? "text" : "numeric"}
                autoComplete="one-time-code"
                autoFocus
              />
              <div className="auth-submit">
                {turnstileHost}
                <Button label="Sign in" variant="primary" type="submit" disabled={busy || gated} />
                {turnstileWaiting}
              </div>
              <div className="row auth-secondary">
                <button
                  type="button"
                  className="ghost"
                  disabled={busy}
                  onClick={() => {
                    setStep("credentials");
                    setSecond("");
                    setUseRecovery(false);
                    setError("");
                    turnstile.reset();
                  }}
                >
                  Back
                </button>
                {status.recovery_available ? (
                  <button
                    type="button"
                    className="ghost"
                    disabled={busy}
                    onClick={() => {
                      setUseRecovery((prev) => !prev);
                      setSecond("");
                      setError("");
                    }}
                  >
                    {useRecovery ? "Use authenticator instead" : "Use a recovery code instead"}
                  </button>
                ) : null}
              </div>
            </Fragment>
          ) : (
            <Fragment key="credentials">
              <TextField
                label="Username"
                name="username"
                value={username}
                onChange={setUsername}
                autoComplete="username"
                autoFocus
              />
              <TextField
                label="Password"
                name="password"
                value={password}
                onChange={setPassword}
                type="password"
                autoComplete={setup ? "new-password" : "current-password"}
                hint={setup ? "At least 12 characters." : undefined}
              />
              {setup ? (
                <TextField
                  label="Setup code"
                  name="setup-code"
                  value={setupCode}
                  onChange={setSetupCode}
                  autoComplete="off"
                  hint="Read from the 0600 file in the data directory."
                />
              ) : null}
              {!setup && !status.totp_required && useRecovery ? (
                <TextField
                  label="Recovery code"
                  name="recovery-code"
                  value={second}
                  onChange={setSecond}
                  inputMode="text"
                  autoComplete="one-time-code"
                />
              ) : null}
              {/* the widget mounts wherever a POST can originate: the code
                  step for TOTP, the credentials step for password-only and
                  passkey logins (assert/verify also requires the token) */}
              {widgetOnCredentialsStep ? (
                <div className="auth-submit">
                  {turnstileHost}
                  <Button
                    label={submitLabel}
                    variant="primary"
                    type="submit"
                    disabled={busy || gated}
                  />
                  {turnstileWaiting}
                </div>
              ) : (
                <Button
                  label={submitLabel}
                  variant="primary"
                  type="submit"
                  disabled={busy}
                />
              )}
              {!setup ? (
                <>
                  {status.passkey_available ? (
                    <>
                      <div className="auth-divider" aria-hidden="true">or</div>
                      {/* the sibling idiom (Janus): a full-width outline button
                          with the passkey glyph, not a bare text link */}
                      <div className="auth-passkey">
                        <Button
                          label="Use passkey"
                          onClick={() => void passkey()}
                          disabled={busy || widgetResponseMissing}
                        >
                          <IconPasskey size={18} />
                        </Button>
                      </div>
                    </>
                  ) : null}
                  {/* recovery is a TOTP fallback: on the code step when TOTP is
                      enabled; inline here only in the TOTP-off recovery window */}
                  {!status.totp_required && status.recovery_available ? (
                    <div className="row auth-secondary">
                      <button
                        type="button"
                        className="ghost"
                        disabled={busy}
                        onClick={() => {
                          setUseRecovery((prev) => !prev);
                          setSecond("");
                          setError("");
                        }}
                      >
                        {useRecovery ? "Use password only" : "Use a recovery code"}
                      </button>
                    </div>
                  ) : null}
                </>
              ) : null}
            </Fragment>
          )}
        </form>
      </div>
    </div>
  );
}