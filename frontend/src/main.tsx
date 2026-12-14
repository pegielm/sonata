import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";
import "./styles/beautiful.css";
import { applyTheme, applyOverrides, applyUiMode, getStoredTheme } from "./theme";

applyTheme(getStoredTheme());
applyOverrides(); // custom palette/shape/font overrides layered on top of the preset
applyUiMode(); // structural UI layout skin (original / vscode / claude)

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
