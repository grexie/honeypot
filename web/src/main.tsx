import "./bootstrapConsole";

import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { initPosthogAnalytics } from "./services/analytics";
import "./styles/globals.css";

initPosthogAnalytics();

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
