import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { apiGet } from "../api/client";
import { requestGlobalRefresh } from "../api/hooks";
import type { DeviceRead, Page } from "../api/types";

interface PaletteEntry {
  id: string;
  group: string;
  label: string;
  hint: string;
  to?: string;
  action?: () => void;
}

const PAGES: PaletteEntry[] = [
  { id: "page-dashboard", group: "Pages", label: "Dashboard", hint: "Network overview, capabilities, recent activity", to: "/" },
  { id: "page-devices", group: "Pages", label: "Devices", hint: "Inventory, MAC/IP addresses, identity confidence", to: "/devices" },
  { id: "page-interfaces", group: "Pages", label: "Interfaces", hint: "SNMP interfaces and interface traffic", to: "/interfaces" },
  { id: "page-traffic", group: "Pages", label: "Traffic", hint: "Historical charts and samples", to: "/traffic" },
  { id: "page-adapters", group: "Pages", label: "Adapters", hint: "SNMP status, IPFIX runtime, diagnostics", to: "/adapters" },
];

const ACTIONS: PaletteEntry[] = [
  {
    id: "action-refresh",
    group: "Actions",
    label: "Reload current page data",
    hint: "Re-fetch the data shown on this page",
    action: () => requestGlobalRefresh(),
  },
];

// The palette re-opens often; cache the device list briefly so opening it does not
// re-request the whole inventory every time.
const DEVICE_CACHE_TTL_MS = 60_000;
let deviceCache: { at: number; items: DeviceRead[] } | null = null;

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [devices, setDevices] = useState<DeviceRead[] | null>(deviceCache?.items ?? null);
  const [deviceError, setDeviceError] = useState<string | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const previousFocus = useRef<Element | null>(null);

  useEffect(() => {
    if (!open) return;
    previousFocus.current = document.activeElement;
    setQuery("");
    setActiveIndex(0);
    setDeviceError(null);
    const timer = window.setTimeout(() => inputRef.current?.focus(), 0);
    let controller: AbortController | null = null;
    if (deviceCache && Date.now() - deviceCache.at < DEVICE_CACHE_TTL_MS) {
      setDevices(deviceCache.items);
    } else {
      controller = new AbortController();
      const signal = controller.signal;
      apiGet<Page<DeviceRead>>("/devices", { limit: 200, offset: 0 }, signal)
        .then((page) => {
          deviceCache = { at: Date.now(), items: page.items };
          setDevices(page.items);
        })
        .catch(() => {
          if (!signal.aborted) setDeviceError("Devices could not be loaded.");
        });
    }
    return () => {
      window.clearTimeout(timer);
      controller?.abort();
      if (previousFocus.current instanceof HTMLElement) previousFocus.current.focus();
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  const entries = useMemo<PaletteEntry[]>(() => {
    const needle = query.trim().toLowerCase();
    const actionMatches = ACTIONS.filter(
      (entry) => !needle || `${entry.label} ${entry.hint}`.toLowerCase().includes(needle),
    );
    const pageMatches = PAGES.filter(
      (page) => !needle || `${page.label} ${page.hint}`.toLowerCase().includes(needle),
    );
    const deviceMatches = (devices ?? [])
      .filter((device) => {
        if (!needle) return false;
        const haystack = [
          device.device_id,
          device.mac_address,
          device.hostname ?? "",
          ...device.current_ip_addresses,
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(needle);
      })
      .slice(0, 8)
      .map<PaletteEntry>((device) => ({
        id: `device-${device.device_id}`,
        group: "Devices",
        label: device.hostname || device.mac_address,
        hint: `${device.mac_address}${device.current_ip_addresses.length ? ` · ${device.current_ip_addresses.join(", ")}` : ""}`,
        to: `/devices/${encodeURIComponent(device.device_id)}`,
      }));
    return [...actionMatches, ...pageMatches, ...deviceMatches];
  }, [devices, query]);

  useEffect(() => {
    if (activeIndex >= entries.length) setActiveIndex(0);
  }, [entries, activeIndex]);

  if (!open) return null;

  const select = (entry: PaletteEntry | undefined) => {
    if (!entry) return;
    onClose();
    if (entry.action) {
      entry.action();
      return;
    }
    if (entry.to) navigate(entry.to);
  };

  const onInputKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((index) => (entries.length === 0 ? 0 : (index + 1) % entries.length));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((index) => (entries.length === 0 ? 0 : (index - 1 + entries.length) % entries.length));
    } else if (event.key === "Enter") {
      event.preventDefault();
      select(entries[activeIndex]);
    } else if (event.key === "Tab") {
      // Keep focus inside the dialog: input -> close button -> input.
      const panel = panelRef.current;
      if (!panel) return;
      const focusables = Array.from(
        panel.querySelectorAll<HTMLElement>('input, button, [href], [tabindex]:not([tabindex="-1"])'),
      );
      if (focusables.length === 0) return;
      const current = document.activeElement;
      const index = focusables.indexOf(current as HTMLElement);
      const nextIndex = event.shiftKey
        ? (index - 1 + focusables.length) % focusables.length
        : (index + 1) % focusables.length;
      event.preventDefault();
      focusables[nextIndex]?.focus();
    }
  };

  const activeEntry = entries[activeIndex];
  let lastGroup = "";

  return (
    <div
      className="cmd-palette-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        className="cmd-palette"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
      >
        <div className="flex items-center gap-2 border-b border-rule px-3 py-2">
          <span className="mono-label shrink-0">Go to</span>
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={onInputKeyDown}
            className="h-8 w-full min-w-0 border-0 bg-transparent text-sm text-ink outline-none placeholder:text-muted"
            placeholder="Page, device, MAC or IP address…"
            aria-label="Search pages, actions and devices"
            role="combobox"
            aria-expanded="true"
            aria-autocomplete="list"
            aria-controls="cmd-results"
            aria-activedescendant={activeEntry ? `cmd-opt-${activeEntry.id}` : undefined}
            autoComplete="off"
            spellCheck={false}
          />
          <button type="button" className="btn btn--ghost btn--sm shrink-0" onClick={onClose}>
            Esc
          </button>
        </div>
        <div id="cmd-results" className="max-h-[60vh] overflow-y-auto py-1" role="listbox" aria-label="Results">
          {entries.length === 0 ? (
            <p className="px-3 py-4 text-sm text-muted">
              {deviceError ?? "No page, action or device matches that search."}
            </p>
          ) : (
            entries.map((entry, index) => {
              const showGroup = entry.group !== lastGroup;
              lastGroup = entry.group;
              return (
                <div key={entry.id}>
                  {showGroup ? <p className="mono-label px-3 pt-2 pb-1">{entry.group}</p> : null}
                  <button
                    id={`cmd-opt-${entry.id}`}
                    type="button"
                    role="option"
                    aria-selected={index === activeIndex}
                    className="cmd-item"
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => select(entry)}
                  >
                    <span className="min-w-0 truncate font-medium">{entry.label}</span>
                    <span className="hidden min-w-0 shrink-0 truncate font-mono text-[11px] text-muted sm:block sm:max-w-[55%]">
                      {entry.hint}
                    </span>
                  </button>
                </div>
              );
            })
          )}
        </div>
        <div className="flex items-center justify-between gap-3 border-t border-rule px-3 py-2 text-[11px] text-muted">
          <span className="flex items-center gap-2">
            <span className="kbd">↑</span>
            <span className="kbd">↓</span>
            to move
          </span>
          <span className="flex items-center gap-2">
            <span className="kbd">Enter</span>
            to open
          </span>
        </div>
      </div>
    </div>
  );
}
