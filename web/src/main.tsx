import { Component, StrictMode, type ErrorInfo, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles.css";

/** Shows the problem instead of a blank page if the dashboard fails. */
class ErrorBoundary extends Component<{ children: ReactNode }, { message: string | null }> {
  state = { message: null as string | null };

  static getDerivedStateFromError(error: unknown) {
    return { message: error instanceof Error ? error.message : String(error) };
  }

  componentDidCatch(error: unknown, info: ErrorInfo) {
    console.error("GlassJail dashboard failed:", error, info.componentStack);
  }

  render() {
    if (this.state.message !== null) {
      return (
        <main className="shell">
          <div className="placeholder">The dashboard could not render: {this.state.message}</div>
        </main>
      );
    }
    return this.props.children;
  }
}

function mount() {
  const root = document.getElementById("root");
  if (!root) return;
  try {
    createRoot(root).render(
      <StrictMode>
        <ErrorBoundary>
          <App />
        </ErrorBoundary>
      </StrictMode>,
    );
  } catch (error) {
    root.textContent = `The dashboard could not start: ${
      error instanceof Error ? error.message : String(error)
    }`;
  }
}

// Served live, this code is a deferred module and the page is ready. In a
// saved report it is inlined in the head and runs while the page is still
// being parsed, so wait for the mount point to exist.
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", mount, { once: true });
} else {
  mount();
}
