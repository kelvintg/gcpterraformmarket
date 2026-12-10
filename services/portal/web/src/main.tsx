import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { initFirebase } from "./firebase";
import { SessionProvider } from "./session";
import "./styles.css";

const root = createRoot(document.getElementById("root")!);

initFirebase()
  .then(() =>
    root.render(
      <StrictMode>
        <BrowserRouter>
          <SessionProvider>
            <App />
          </SessionProvider>
        </BrowserRouter>
      </StrictMode>,
    ),
  )
  .catch((e: Error) =>
    root.render(
      <div className="auth-page">
        <div className="auth-card">
          <h2>Portal unavailable</h2>
          <p>{e.message}</p>
        </div>
      </div>,
    ),
  );
