import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { Spinner } from "./components";
import { config } from "./firebase";
import { Admin, Rules, Sources } from "./pages/admin";
import { AlertDetail, Alerts } from "./pages/alerts";
import { Assistant } from "./pages/assistant";
import { AuthAction, Login, MfaEnroll, NoAccess } from "./pages/auth";
import { CaseDetail, Cases } from "./pages/cases";
import { Dashboard } from "./pages/dashboard";
import { Hunt } from "./pages/hunt";
import { canEdit, Me, useSession } from "./session";

const NAV: { to: string; label: string; icon: string; analyst?: boolean; admin?: boolean }[] = [
  { to: "/", label: "Overview", icon: "◧" },
  { to: "/alerts", label: "Alerts", icon: "⚑" },
  { to: "/cases", label: "Cases", icon: "▤" },
  { to: "/hunt", label: "Hunt", icon: "⌕", analyst: true },
  { to: "/assistant", label: "Assistant", icon: "✦", analyst: true },
  { to: "/sources", label: "Sources", icon: "⇅" },
  { to: "/rules", label: "Detections", icon: "◎" },
  { to: "/admin", label: "Admin", icon: "⚙", admin: true },
];

function Shell({ me, onLogout }: { me: Me; onLogout: () => void }) {
  const items = NAV.filter((n) => (!n.analyst || canEdit(me)) && (!n.admin || me.role === "admin"));
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <img src="/favicon.svg" alt="" width={28} height={28} />
          <div>
            <div className="brand-name">SOC portal</div>
            <div className="brand-sub">{config().customer}</div>
          </div>
        </div>
        <nav>
          {items.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === "/"} className={({ isActive }) => (isActive ? "active" : "")}>
              <span className="icon" aria-hidden>
                {n.icon}
              </span>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="small">{me.email}</div>
          <div className="muted small">{me.role}</div>
          <button className="btn ghost small" onClick={onLogout}>
            Sign out
          </button>
          <div className="muted tiny">
            SecurityOperationCenterFirst · {config().release}
          </div>
        </div>
      </aside>
      <main className="content">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/alerts/:id" element={<AlertDetail />} />
          <Route path="/cases" element={<Cases />} />
          <Route path="/cases/:id" element={<CaseDetail />} />
          <Route path="/hunt" element={canEdit(me) ? <Hunt /> : <Navigate to="/" />} />
          <Route path="/assistant" element={canEdit(me) ? <Assistant /> : <Navigate to="/" />} />
          <Route path="/sources" element={<Sources />} />
          <Route path="/rules" element={<Rules />} />
          <Route path="/admin" element={me.role === "admin" ? <Admin /> : <Navigate to="/" />} />
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </main>
    </div>
  );
}

export default function App() {
  const { state, logout } = useSession();
  // Email action links (set/reset password, verify email) work regardless of session state.
  if (location.pathname === "/auth/action") return <AuthAction />;
  switch (state.kind) {
    case "loading":
      return (
        <div className="auth-page">
          <Spinner />
        </div>
      );
    case "signed_out":
      return <Login />;
    case "needs_mfa":
      return <MfaEnroll />;
    case "no_access":
      return <NoAccess message={state.message} />;
    case "ready":
      return <Shell me={state.me} onLogout={() => void logout()} />;
  }
}
