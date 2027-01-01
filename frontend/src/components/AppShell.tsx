import { Suspense, useCallback, useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";

import { useApi, type AsyncState } from "../api/hooks";
import type { StatusResponse } from "../api/types";
import { CommandPalette } from "./CommandPalette";
import { LoadingState } from "./DataState";

export interface ShellContext {
  status: AsyncState<StatusResponse>;
}

const NAV = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/devices", label: "Devices", end: false },
  { to: "/interfaces", label: "Interfaces", end: false },
  { to: "/traffic", label: "Traffic", end: false },
  { to: "/adapters", label: "Adapters", end: false },
];

export function AppShell() {
  const location = useLocation();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const status = useApi<StatusResponse>("/status");

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, []);

  const closePalette = useCallback(() => setPaletteOpen(false), []);

  let apiTone: "ok" | "warn" | "danger" | "unknown" = "unknown";
  let apiLabel = "API …";
  if (status.error) {
    apiTone = "danger";
    apiLabel = status.error.includes("unreachable") ? "API offline" : "API error";
  } else if (status.data) {
    apiTone = status.data.status === "ok" ? "ok" : "warn";
    apiLabel = status.data.status === "ok" ? "API ok" : "Degraded";
  }

  return (
    <div className="flex min-h-[100dvh] flex-col">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header
        className="sticky top-0 border-b border-rule"
        style={{
          zIndex: "var(--z-sticky)",
          background: "color-mix(in oklch, var(--color-paper) 88%, transparent)",
          backdropFilter: "blur(10px) saturate(140%)",
        }}
      >
        <div className="page-wrap flex h-14 items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-5">
            <NavLink to="/" className="flex shrink-0 items-center gap-2" aria-label="HomeNet Monitor home">
              <span aria-hidden="true" className="inline-block h-2.5 w-2.5" style={{ background: "var(--color-accent)" }} />
              <span className="font-display text-[15px] font-semibold tracking-tight text-ink whitespace-nowrap">
                HomeNet Monitor
              </span>
            </NavLink>
            <nav className="hidden items-center gap-0.5 lg:flex" aria-label="Primary">
              {NAV.map((item) => (
                <NavLink key={item.to} to={item.to} end={item.end} className="nav-link">
                  {item.label}
                </NavLink>
              ))}
            </nav>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <span className={`chip chip--${apiTone} hidden sm:inline-flex`} title={status.data?.database.path ?? undefined}>
              {apiLabel}
            </span>
            <button
              type="button"
              className="cmd-trigger"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
              aria-keyshortcuts="Meta+K Control+K"
            >
              <span className="hidden sm:inline">Search</span>
              <span className="flex items-center gap-1">
                <span className="kbd">⌘</span>
                <span className="kbd">K</span>
              </span>
            </button>
            <button
              type="button"
              className="btn btn--outline btn--sm lg:hidden"
              aria-expanded={menuOpen}
              aria-controls="mobile-nav"
              onClick={() => setMenuOpen((open) => !open)}
            >
              {menuOpen ? "Close" : "Menu"}
            </button>
          </div>
        </div>
        {menuOpen ? (
          <nav id="mobile-nav" className="border-t border-rule lg:hidden" aria-label="Primary mobile">
            <div className="page-wrap flex flex-col py-2">
              {NAV.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    `flex items-center justify-between border-b border-rule py-3 text-sm font-medium last:border-b-0 ${
                      isActive ? "text-ink" : "text-ink-2"
                    }`
                  }
                >
                  <span>{item.label}</span>
                  <span aria-hidden="true" className="mono-label">
                    {item.end ? "/" : `/${item.to.replace("/", "")}`}
                  </span>
                </NavLink>
              ))}
            </div>
          </nav>
        ) : null}
      </header>

      <main id="main" className="page-wrap flex-1 py-8 sm:py-10">
        <Suspense fallback={<LoadingState />}>
          <Outlet context={{ status } satisfies ShellContext} />
        </Suspense>
      </main>

      <footer className="hairline">
        <div className="page-wrap flex flex-col gap-2 py-5 font-mono text-[11px] leading-relaxed text-muted sm:flex-row sm:items-center sm:justify-between sm:gap-6">
          <p>HomeNet Monitor · self-hosted home network telemetry · API v1</p>
          <p>Interface traffic and device traffic are separate measurements and are never summed.</p>
        </div>
      </footer>

      <CommandPalette open={paletteOpen} onClose={closePalette} />
    </div>
  );
}
