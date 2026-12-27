import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { Language } from "../types/api";
import { en, type Messages } from "./en";
import { ru } from "./ru";

const STORAGE_KEY = "runbookpilot.lang";

const DICTS: Record<Language, Messages> = { en, ru };

function detectInitialLanguage(): Language {
  try {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("lang");
    if (q === "en" || q === "ru") return q;
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "ru") return saved;
  } catch {
    // Ignore storage/location access issues.
  }
  const langs = navigator.languages ?? [navigator.language];
  return langs.some((l) => l.toLowerCase().startsWith("ru")) ? "ru" : "en";
}

interface I18nContextValue {
  lang: Language;
  setLang: (lang: Language) => void;
  t: Messages;
  formatNumber: (value: number, maxFractionDigits?: number) => string;
  formatUsd: (value: number) => string;
  formatPercent: (value: number, maxFractionDigits?: number) => string;
  formatTime: (iso?: string | null) => string;
  formatDateTime: (iso?: string | null) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Language>(detectInitialLanguage);

  const setLang = useCallback((next: Language) => {
    setLangState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
      const url = new URL(window.location.href);
      url.searchParams.set("lang", next);
      window.history.replaceState({}, "", url.toString());
    } catch {
      // Non-critical UI preference persistence.
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const value = useMemo<I18nContextValue>(() => {
    const locale = lang === "ru" ? "ru-RU" : "en-US";
    return {
      lang,
      setLang,
      t: DICTS[lang],
      formatNumber: (v, maxFractionDigits = 0) =>
        new Intl.NumberFormat(locale, { maximumFractionDigits: maxFractionDigits }).format(v),
      formatUsd: (v) =>
        new Intl.NumberFormat(locale, {
          style: "currency",
          currency: "USD",
          minimumFractionDigits: v > 0 && v < 0.01 ? 4 : 2,
          maximumFractionDigits: v > 0 && v < 0.01 ? 6 : 4,
        }).format(v),
      formatPercent: (v, maxFractionDigits = 1) =>
        new Intl.NumberFormat(locale, {
          style: "percent",
          maximumFractionDigits: maxFractionDigits,
        }).format(v),
      formatTime: (iso) => {
        if (!iso) return "—";
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return iso;
        return new Intl.DateTimeFormat(locale, {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }).format(d);
      },
      formatDateTime: (iso) => {
        if (!iso) return "—";
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return iso;
        return new Intl.DateTimeFormat(locale, {
          month: "short",
          day: "2-digit",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }).format(d);
      },
    };
  }, [lang, setLang]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used within I18nProvider");
  return ctx;
}
