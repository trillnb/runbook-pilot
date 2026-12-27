import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/app.css";
import { App } from "./App";
import { I18nProvider } from "./i18n";
import { TokenHighlightProvider } from "./lib/tokenizer";

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("Root element #root not found");
}

createRoot(rootEl).render(
  <StrictMode>
    <I18nProvider>
      <TokenHighlightProvider>
        <App />
      </TokenHighlightProvider>
    </I18nProvider>
  </StrictMode>,
);
