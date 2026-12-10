import { initializeApp } from "firebase/app";
import { Auth, browserSessionPersistence, initializeAuth } from "firebase/auth";

export interface PortalConfig {
  tenant: string;
  customer: string;
  release: string;
  requireMfa: boolean;
  firebase: { apiKey: string; authDomain: string; projectId: string; appId: string };
}

let _auth: Auth | null = null;
let _config: PortalConfig | null = null;

export async function initFirebase(): Promise<PortalConfig> {
  const res = await fetch("/config.json", { cache: "no-store" });
  if (!res.ok) throw new Error(`Cannot load portal configuration (${res.status})`);
  _config = (await res.json()) as PortalConfig;
  const app = initializeApp(_config.firebase);
  // Session persistence: the analyst session ends when the browser tab closes. No popup/redirect
  // resolver is registered, so no third-party iframes are loaded (strict CSP).
  _auth = initializeAuth(app, { persistence: browserSessionPersistence });
  return _config;
}

export function auth(): Auth {
  if (!_auth) throw new Error("Firebase not initialised");
  return _auth;
}

export function config(): PortalConfig {
  if (!_config) throw new Error("Configuration not loaded");
  return _config;
}
