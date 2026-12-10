import { onIdTokenChanged, signOut, User } from "firebase/auth";
import { createContext, ReactNode, useContext, useEffect, useState } from "react";
import { api, ApiError, onAuthProblem } from "./api";
import { auth } from "./firebase";

export interface Me {
  uid: string;
  email: string;
  role: "viewer" | "analyst" | "admin";
  mfa: boolean;
  mfa_required: boolean;
  tenant: string;
  customer: string;
}

type State =
  | { kind: "loading" }
  | { kind: "signed_out" }
  | { kind: "needs_mfa"; user: User; me: Me }
  | { kind: "no_access"; user: User; message: string }
  | { kind: "ready"; user: User; me: Me };

const Ctx = createContext<{ state: State; logout: () => Promise<void>; refresh: () => Promise<void> }>({
  state: { kind: "loading" },
  logout: async () => {},
  refresh: async () => {},
});

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ kind: "loading" });

  async function resolve(user: User | null) {
    if (!user) return setState({ kind: "signed_out" });
    try {
      const me = await api<Me>("/api/v1/me");
      if (me.mfa_required && !me.mfa) setState({ kind: "needs_mfa", user, me });
      else setState({ kind: "ready", user, me });
    } catch (e) {
      const err = e as ApiError;
      setState({ kind: "no_access", user, message: err.message || "No access" });
    }
  }

  useEffect(() => onIdTokenChanged(auth(), (u) => void resolve(u)), []);
  useEffect(
    () =>
      onAuthProblem((e) => {
        if (e.code === "mfa_required" && auth().currentUser) void resolve(auth().currentUser);
        else if (["revoked", "invalid_token", "unauthenticated", "disabled"].includes(e.code)) void signOut(auth());
      }),
    [],
  );

  const value = {
    state,
    logout: () => signOut(auth()),
    refresh: async () => {
      await auth().currentUser?.getIdToken(true);
      await resolve(auth().currentUser);
    },
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export const useSession = () => useContext(Ctx);

export function useMe(): Me {
  const { state } = useSession();
  if (state.kind !== "ready") throw new Error("not signed in");
  return state.me;
}

export function canEdit(me: Me) {
  return me.role === "analyst" || me.role === "admin";
}
