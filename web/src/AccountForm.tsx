import { FormEvent, useEffect, useMemo, useRef, useState } from "react";

import { generatePassword, getPasswordLevel } from "./lib/crypto";
import { currentTotp } from "./lib/totp";
import { AccountEntry } from "./types";
import {
  iconSources,
  openTargets,
  preferredTarget,
  splitUris
} from "./lib/accountLinks";

const levelCopy = ["Weak", "Good", "Strong"];

const secretFromOtp = (value: string): string => {
  const text = value.trim();
  if (!text) return "";
  if (text.toLowerCase().startsWith("otpauth://")) {
    try {
      return new URL(text).searchParams.get("secret")?.replace(/\s/g, "") ?? "";
    } catch {
      return "";
    }
  }
  return text.replace(/\s/g, "").toUpperCase();
};

function SiteMark({ url, label, compact = false }: { url: string; label: string; compact?: boolean }) {
  const sources = iconSources(url);
  const [index, setIndex] = useState(0);
  if (!sources.length || index >= sources.length) {
    return <span className={compact ? "avatar compact-mark" : "avatar"} aria-label={label} />;
  }
  return (
    <img
      className={compact ? "site-mark compact-mark" : "site-mark"}
      alt=""
      src={sources[index]}
      referrerPolicy="no-referrer"
      onError={() => setIndex((current) => current + 1)}
    />
  );
}

function LiveCode({ secret }: { secret: string }) {
  const [code, setCode] = useState("");
  useEffect(() => {
    let stop = false;
    const tick = () => {
      void currentTotp(secret).then((next) => {
        if (!stop) setCode(next);
      });
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => {
      stop = true;
      window.clearInterval(timer);
    };
  }, [secret]);
  return <p className="live-code">{code}</p>;
}

function TwoFactorField({ initial, url, label }: { initial: string; url: string; label: string }) {
  const [secret, setSecret] = useState(initial);
  const [note, setNote] = useState("");
  const [scanning, setScanning] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);

  const stopCamera = () => {
    const video = videoRef.current;
    const stream = video?.srcObject;
    if (stream instanceof MediaStream) stream.getTracks().forEach((track) => track.stop());
    if (video) video.srcObject = null;
    setScanning(false);
  };

  const scan = async () => {
    const Detector = (window as unknown as { BarcodeDetector?: new (options: { formats: string[] }) => { detect: (source: HTMLVideoElement) => Promise<Array<{ rawValue: string }>> } }).BarcodeDetector;
    if (!Detector || !navigator.mediaDevices?.getUserMedia) {
      setNote("Paste the setup key or otpauth link. This browser cannot scan a code.");
      return;
    }
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    const video = videoRef.current;
    if (!video) {
      stream.getTracks().forEach((track) => track.stop());
      return;
    }
    video.srcObject = stream;
    setScanning(true);
    await video.play();
    const detector = new Detector({ formats: ["qr_code"] });
    const started = Date.now();
    const tick = async () => {
      if (Date.now() - started > 20000) {
        stopCamera();
        setNote("No code found. Paste the setup key instead.");
        return;
      }
      const codes = await detector.detect(video).catch(() => []);
      const found = secretFromOtp(codes[0]?.rawValue ?? "");
      if (found) {
        setSecret(found);
        stopCamera();
        setNote("Code captured. It stays inside this encrypted vault.");
        return;
      }
      window.setTimeout(() => void tick(), 400);
    };
    void tick();
  };

  return (
    <div className="field">
      <span>Authenticator</span>
      <input name="totp" value={secret} onChange={(event) => setSecret(secretFromOtp(event.target.value) || event.target.value)} autoComplete="off" placeholder="Paste setup key or otpauth link" />
      <video ref={videoRef} className={scanning ? "scan-video live" : "scan-video"} muted playsInline />
      <button type="button" className="secondary" onClick={() => void scan()}>
        Scan 2FA code
      </button>
      {secret && (
        <p className="auth-code">
          <SiteMark url={url} label={label} />
          <LiveCode secret={secret} />
        </p>
      )}
      {note && <p className="hint">{note}</p>}
    </div>
  );
}

export function AccountForm({
  account,
  onSubmit,
  onOpen,
  onDelete,
  onBack
}: {
  account: AccountEntry;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onOpen: (url: string, password: string) => void;
  onDelete?: () => void;
  onBack?: () => void;
}) {
  const [password, setPassword] = useState(account.password);
  const [visible, setVisible] = useState(false);
  const [copied, setCopied] = useState(false);
  const [url, setUrl] = useState(account.url);
  const [uris, setUris] = useState(account.uris.join(", "));
  const [chosen, setChosen] = useState(
    () =>
      preferredTarget(
        openTargets(account.url, account.uris, account.service || "This account")
      )?.url ?? ""
  );
  const level = getPasswordLevel(password);
  const isNew = !account.service && !account.username;
  const targets = useMemo(
    () => openTargets(url, splitUris(uris), account.service || "This account"),
    [url, uris, account.service]
  );

  useEffect(() => {
    setChosen((current) =>
      targets.some((target) => target.url === current) ? current : (preferredTarget(targets)?.url ?? "")
    );
  }, [targets]);

  return (
    <form onSubmit={onSubmit} className="panel stack detail">
      {onBack && (
        <button type="button" className="ghost" onClick={onBack}>
          Back to logins
        </button>
      )}
      <div>
        <p className="eyebrow">{isNew ? "New login" : "Saved login"}</p>
        <h2>{isNew ? "Add an account" : account.service}</h2>
      </div>
      <label>
        Service
        <input name="service" defaultValue={account.service} placeholder="Example Mail" />
      </label>
      <label>
        Username
        <input name="username" defaultValue={account.username} autoComplete="off" placeholder="ada@example.com" />
      </label>
      <label>
        URL
        <input
          name="url"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          placeholder="https://www.t-mobile.com"
        />
      </label>
      <label>
        More URIs
        <input
          name="uris"
          value={uris}
          onChange={(event) => setUris(event.target.value)}
          placeholder="https://account.t-mobile.com/signin"
        />
      </label>
      <p className="hint">
        Put the website in URL. Put the sign-in page, or the page behind My account, in More URIs.
      </p>
      <div className="field">
        <span>My account</span>
        <div className="row">
          <select
            aria-label="My account"
            value={chosen}
            onChange={(event) => setChosen(event.target.value)}
            disabled={!targets.length}
          >
            {!targets.length && <option value="">Add a URL first</option>}
            {targets.map((target) => (
              <option key={target.url} value={target.url}>
                {target.label} · {target.host}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="compact"
            disabled={!chosen}
            onClick={() => onOpen(chosen, password)}
          >
            Open
          </button>
        </div>
        {targets.length > 0 && (
          <span className="mark-cluster pages">
            {targets.map((target) => (
              <button
                key={target.url}
                type="button"
                className="page-chip"
                onClick={() => onOpen(target.url, password)}
              >
                <SiteMark url={target.url} label={target.label} compact />
                <span>{target.label}</span>
              </button>
            ))}
          </span>
        )}
      </div>
      <div className="field">
        <span>Password</span>
        <div className="row">
          <input
            name="password"
            aria-label="Password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            type={visible ? "text" : "password"}
            autoComplete="new-password"
            placeholder="Password"
          />
          <button type="button" className="secondary compact" onClick={() => setVisible(!visible)}>
            {visible ? "Hide" : "Show"}
          </button>
        </div>
      </div>
      <div className="strength" aria-label={`Password level ${level}`}>
        <span className={`bar level-${level}`} />
        <span className={`bar ${level >= 1 ? `level-${level}` : ""}`} />
        <span className={`bar ${level >= 2 ? "level-2" : ""}`} />
        <p className={`level level-${level}`}>{levelCopy[level] ?? "Add a password"}</p>
      </div>
      <div className="row wrap">
        <button type="button" className="secondary" onClick={() => setPassword(generatePassword())}>
          Generate
        </button>
        <button
          type="button"
          className="secondary"
          onClick={() => {
            void navigator.clipboard.writeText(password);
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1600);
          }}
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <TwoFactorField initial={account.totpSecret} url={account.url} label={account.service} />
      <label>
        Notes
        <textarea name="notes" defaultValue={account.notes} placeholder="Optional" />
      </label>
      <button type="submit">{isNew ? "Save login" : "Update login"}</button>
      {onDelete && (
        <button type="button" className="ghost danger-text" onClick={onDelete}>
          Delete this login
        </button>
      )}
    </form>
  );
}
