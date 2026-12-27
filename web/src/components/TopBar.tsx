import { Activity, ClipboardList, FileCheck2, Menu, Plug, Shield, X } from "lucide-react";
import { useRef, type KeyboardEvent } from "react";
import { useI18n } from "../i18n";
import type { ActiveTab, HealthResponse, RunMode } from "../types/api";

export type StreamStatus =
  | "idle"
  | "connecting"
  | "live"
  | "reconnecting"
  | "interrupted"
  | "closed"
  | "error";

interface TopBarProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  mode: RunMode;
  streamStatus: StreamStatus;
  health: HealthResponse | null;
  healthError: boolean;
  mobileRailOpen: boolean;
  onToggleMobileRail: () => void;
}

export function TopBar({
  activeTab,
  onTabChange,
  mode,
  streamStatus,
  health,
  healthError,
  mobileRailOpen,
  onToggleMobileRail,
}: TopBarProps) {
  const { lang, setLang, t } = useI18n();
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const tabs: { id: ActiveTab; label: string; icon: typeof Activity }[] = [
    { id: "console", label: t.tabs.console, icon: Activity },
    { id: "eval", label: t.tabs.eval, icon: FileCheck2 },
    { id: "audit", label: t.tabs.audit, icon: ClipboardList },
    { id: "connectors", label: t.tabs.connectors, icon: Plug },
  ];

  const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = tabs.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    const targetTab = tabs[nextIdx];
    if (targetTab) {
      onTabChange(targetTab.id);
      tabRefs.current[nextIdx]?.focus();
    }
  };

  const streamLabel = t.stream[streamStatus];

  return (
    <header className="top-bar">
      <div className="top-bar-left">
        {activeTab === "console" && (
          <button
            type="button"
            className="btn-icon mobile-rail-toggle"
            aria-label={mobileRailOpen ? t.controls.closeControls : t.controls.openControls}
            aria-expanded={mobileRailOpen}
            data-testid="mobile-rail-toggle"
            onClick={onToggleMobileRail}
          >
            {mobileRailOpen ? (
              <X size={16} strokeWidth={1.5} aria-hidden="true" />
            ) : (
              <Menu size={16} strokeWidth={1.5} aria-hidden="true" />
            )}
          </button>
        )}

        <div className="brand" translate="no">
          <span className="brand-mark" aria-hidden="true">
            <Shield size={12} strokeWidth={2} />
          </span>
          <span>{t.appName}</span>
        </div>

        <nav className="view-tabs" role="tablist" aria-label={t.appName}>
          {tabs.map(({ id, label, icon: Icon }, idx) => (
            <button
              key={id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              type="button"
              role="tab"
              className="tab-btn"
              tabIndex={activeTab === id ? 0 : -1}
              aria-selected={activeTab === id}
              data-testid={`tab-${id}`}
              onClick={() => onTabChange(id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
            >
              <Icon size={15} strokeWidth={1.5} aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </nav>
      </div>

      <div className="top-bar-right">
        <span
          className="meta-tag"
          data-testid="mode-indicator"
          data-tone={mode === "live" ? "warn" : undefined}
          title={healthError ? t.health.offline : health ? `${t.health.ok} v${health.version}` : ""}
        >
          {mode === "replay" ? t.modes.replay : t.modes.live}
        </span>

        <div
          className="stream-indicator"
          role="status"
          aria-live="polite"
          data-testid="stream-status"
          data-state={streamStatus}
        >
          <span className="status-dot" data-state={streamStatus} aria-hidden="true" />
          <span className="stream-indicator-label">{streamLabel}</span>
        </div>

        <div className="lang-switch" role="group" aria-label="Language">
          <button
            type="button"
            className="lang-btn"
            aria-pressed={lang === "en"}
            data-testid="lang-en"
            onClick={() => setLang("en")}
          >
            EN
          </button>
          <button
            type="button"
            className="lang-btn"
            aria-pressed={lang === "ru"}
            data-testid="lang-ru"
            onClick={() => setLang("ru")}
          >
            RU
          </button>
        </div>
      </div>
    </header>
  );
}
