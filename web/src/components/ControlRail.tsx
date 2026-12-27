import { Play, RefreshCw } from "lucide-react";
import { useI18n } from "../i18n";
import { ALL_FAULT_TYPES, type FaultType, type IncidentPreset, type RunMode } from "../types/api";

interface ControlRailProps {
  open: boolean;
  presets: IncidentPreset[];
  presetsLoading: boolean;
  presetsError: string | null;
  onRetryPresets: () => void;
  selectedPresetId: string;
  onSelectPreset: (id: string) => void;
  mode: RunMode;
  onModeChange: (mode: RunMode) => void;
  selectedFaults: Set<FaultType>;
  onToggleFault: (fault: FaultType) => void;
  enableWrites: boolean;
  onToggleWrites: (checked: boolean) => void;
  isRunning: boolean;
  onRunTriage: () => void;
}

export function ControlRail({
  open,
  presets,
  presetsLoading,
  presetsError,
  onRetryPresets,
  selectedPresetId,
  onSelectPreset,
  mode,
  onModeChange,
  selectedFaults,
  onToggleFault,
  enableWrites,
  onToggleWrites,
  isRunning,
  onRunTriage,
}: ControlRailProps) {
  const { lang, t } = useI18n();
  const activePreset = presets.find((p) => p.id === selectedPresetId) ?? presets[0] ?? null;

  return (
    <aside
      className="control-rail"
      data-open={open ? "true" : "false"}
      aria-label={t.controls.title}
      data-testid="control-rail"
    >
      <section className="rail-section">
        <h2 className="rail-heading">{t.controls.presetLabel}</h2>

        {presetsLoading && (
          <p className="rail-hint" role="status">
            {t.controls.loadingPresets}
          </p>
        )}

        {presetsError && (
          <div className="preset-summary-box" role="alert">
            <span>{t.controls.presetLoadError}</span>
            <button
              type="button"
              className="btn-secondary"
              data-testid="retry-presets-btn"
              onClick={onRetryPresets}
            >
              <RefreshCw size={14} strokeWidth={1.5} aria-hidden="true" />
              <span>{t.controls.retry}</span>
            </button>
          </div>
        )}

        {!presetsLoading && !presetsError && presets.length > 0 && (
          <div className="preset-list" role="listbox" aria-label={t.controls.presetLabel}>
            {presets.map((preset) => {
              const isSelected = preset.id === activePreset?.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className="preset-item"
                  data-selected={isSelected ? "true" : "false"}
                  data-testid={`preset-${preset.id}`}
                  onClick={() => onSelectPreset(preset.id)}
                >
                  <span className="preset-item-title">{preset.incident.title}</span>
                  <span className="preset-item-meta">
                    <span className="mono" translate="no">
                      {preset.incident.service}
                    </span>
                    <span className="mono" translate="no">
                      {preset.incident.severity}
                    </span>
                    <span translate="no">{preset.incident.language.toUpperCase()}</span>
                  </span>
                </button>
              );
            })}
          </div>
        )}

        {activePreset && (
          <div className="preset-summary-box" data-testid="selected-preset-summary">
            <span>
              {lang === "ru" ? activePreset.summary_ru : activePreset.summary_en}
            </span>
            <div className="meta-kv-row">
              <span className="meta-tag mono" translate="no">
                {activePreset.incident.service}
              </span>
              <span className="meta-tag mono" translate="no">
                {activePreset.incident.severity}
              </span>
              <span className="meta-tag tabular">
                {activePreset.incident.window_minutes} {t.controls.minutesSuffix}
              </span>
            </div>
          </div>
        )}
      </section>

      <section className="rail-section">
        <div className="field-group">
          <label className="field-label" htmlFor="mode-select">
            {t.controls.modeLabel}
          </label>
          <select
            id="mode-select"
            name="mode"
            className="select-input"
            data-testid="mode-select"
            value={mode}
            onChange={(e) => onModeChange(e.target.value as RunMode)}
          >
            <option value="replay">{t.modes.replay}</option>
            <option value="live">{t.modes.live}</option>
          </select>
          <p className="rail-hint">
            {mode === "replay" ? t.controls.modeReplayHint : t.controls.modeLiveHint}
          </p>
        </div>
      </section>

      <section className="rail-section">
        <h2 className="rail-heading">{t.controls.faultsLabel}</h2>
        <p className="rail-hint">{t.controls.faultsHint}</p>
        <div className="toggle-list" role="group" aria-label={t.controls.faultsLabel}>
          {ALL_FAULT_TYPES.map((fault) => {
            const checked = selectedFaults.has(fault);
            return (
              <label
                key={fault}
                className="toggle-row"
                data-checked={checked ? "true" : "false"}
                data-testid={`fault-toggle-${fault}`}
              >
                <input
                  type="checkbox"
                  name={`fault-${fault}`}
                  checked={checked}
                  onChange={() => onToggleFault(fault)}
                />
                <span>{t.faults[fault]}</span>
              </label>
            );
          })}
        </div>
      </section>

      <section className="rail-section">
        <div className="write-switch-box" data-enabled={enableWrites ? "true" : "false"}>
          <label className="toggle-row" data-testid="enable-writes-toggle" style={{ padding: 0 }}>
            <input
              type="checkbox"
              name="enable_writes"
              checked={enableWrites}
              onChange={(e) => onToggleWrites(e.target.checked)}
            />
            <span style={{ fontWeight: 500, color: "var(--text-primary)" }}>
              {t.controls.writesLabel}
            </span>
          </label>
          <p className="rail-hint">{t.controls.writesHint}</p>
        </div>
      </section>

      <section className="rail-section">
        <button
          type="button"
          className="btn-primary btn-full"
          disabled={!activePreset || isRunning}
          data-testid="run-triage-btn"
          onClick={onRunTriage}
        >
          <Play size={15} strokeWidth={1.75} aria-hidden="true" />
          <span>{isRunning ? t.controls.runningButton : t.controls.runButton}</span>
        </button>
      </section>
    </aside>
  );
}
