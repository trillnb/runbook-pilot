import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { useI18n } from "../i18n";

/**
 * Pure React node tokenizer (ZERO `dangerouslySetInnerHTML`) for:
 * 1) Format-preserving HMAC redaction tokens: `<EMAIL_a3f1>`, `<SECRET_9d4e>`, etc.
 * 2) Evidence citations: `[LOG:...]`, `[METRIC:...]`, `[DEPLOY:...]`, `[STATUS:...]`, `[RB:...]`
 */
const TOKEN_OR_REF_RE =
  /(<[A-Z][A-Z0-9_]*_[0-9a-f]{4}>|\[(?:LOG|METRIC|DEPLOY|STATUS|RB):[A-Za-z0-9_.:/#-]+\])/g;

const REDACTION_TOKEN_RE = /^<([A-Z][A-Z0-9_]*)_([0-9a-f]{4})>$/;
const CITATION_REF_RE = /^\[((?:LOG|METRIC|DEPLOY|STATUS|RB):[A-Za-z0-9_.:/#-]+)\]$/;

interface TokenHighlightContextValue {
  activeToken: string | null;
  pinnedToken: string | null;
  copiedToken: string | null;
  setHoverToken: (token: string | null) => void;
  togglePinnedToken: (token: string) => void;
  clearHighlight: () => void;
  copyToken: (token: string) => void;
}

const TokenHighlightContext = createContext<TokenHighlightContextValue | null>(null);

export function TokenHighlightProvider({ children }: { children: ReactNode }) {
  const [hoverToken, setHoverToken] = useState<string | null>(null);
  const [pinnedToken, setPinnedToken] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState<string | null>(null);

  const togglePinnedToken = useCallback((token: string) => {
    setPinnedToken((prev) => (prev === token ? null : token));
  }, []);

  const clearHighlight = useCallback(() => {
    setHoverToken(null);
    setPinnedToken(null);
  }, []);

  const copyToken = useCallback((token: string) => {
    setPinnedToken((prev) => (prev === token ? prev : token));
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(token).then(
        () => {
          setCopiedToken(token);
          window.setTimeout(() => {
            setCopiedToken((curr) => (curr === token ? null : curr));
          }, 1500);
        },
        () => {
          // Clipboard denied; highlighting still works.
        },
      );
    }
  }, []);

  const value = useMemo<TokenHighlightContextValue>(
    () => ({
      activeToken: pinnedToken ?? hoverToken,
      pinnedToken,
      copiedToken,
      setHoverToken,
      togglePinnedToken,
      clearHighlight,
      copyToken,
    }),
    [pinnedToken, hoverToken, copiedToken, togglePinnedToken, clearHighlight, copyToken],
  );

  return (
    <TokenHighlightContext.Provider value={value}>{children}</TokenHighlightContext.Provider>
  );
}

export function useTokenHighlight(): TokenHighlightContextValue {
  const ctx = useContext(TokenHighlightContext);
  if (!ctx) {
    throw new Error("useTokenHighlight must be used within TokenHighlightProvider");
  }
  return ctx;
}

function TokenChip({ token }: { token: string }) {
  const { activeToken, pinnedToken, copiedToken, setHoverToken, copyToken } =
    useTokenHighlight();
  const { t } = useI18n();
  const isActive = activeToken === token;
  const isPinned = pinnedToken === token;
  const isCopied = copiedToken === token;
  const match = REDACTION_TOKEN_RE.exec(token);
  const entityType = match?.[1] ?? "MASKED";

  return (
    <button
      type="button"
      className="hmac-token"
      data-active={isActive ? "true" : "false"}
      data-pinned={isPinned ? "true" : "false"}
      data-entity={entityType}
      data-testid={`hmac-token-${token.slice(1, -1)}`}
      translate="no"
      aria-pressed={isPinned}
      title={isCopied ? t.evidence.copiedToken : `${t.evidence.copyToken}: ${token}`}
      onMouseEnter={() => setHoverToken(token)}
      onMouseLeave={() => setHoverToken(null)}
      onFocus={() => setHoverToken(token)}
      onBlur={() => setHoverToken(null)}
      onClick={() => copyToken(token)}
    >
      {token}
    </button>
  );
}

export function TokenizedText({
  text,
  onCitationClick,
}: {
  text: string;
  onCitationClick?: (refId: string) => void;
}) {
  if (!text) return null;
  const parts = text.split(TOKEN_OR_REF_RE);

  return (
    <>
      {parts.map((part, idx) => {
        if (!part) return null;
        if (REDACTION_TOKEN_RE.test(part)) {
          return <TokenChip key={`${idx}-${part}`} token={part} />;
        }
        const citeMatch = CITATION_REF_RE.exec(part);
        if (citeMatch?.[1]) {
          const refId = citeMatch[1];
          if (onCitationClick) {
            return (
              <button
                key={`${idx}-${refId}`}
                type="button"
                className="inline-ref-btn"
                translate="no"
                onClick={() => onCitationClick(refId)}
              >
                {part}
              </button>
            );
          }
          return (
            <span key={`${idx}-${refId}`} className="inline-ref" translate="no">
              {part}
            </span>
          );
        }
        return <span key={idx}>{part}</span>;
      })}
    </>
  );
}

export function extractTokensFromText(text: string): string[] {
  const found = new Set<string>();
  const matches = text.match(/<[A-Z][A-Z0-9_]*_[0-9a-f]{4}>/g);
  if (matches) {
    for (const m of matches) found.add(m);
  }
  return Array.from(found);
}
