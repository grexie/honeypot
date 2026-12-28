import { useCallback, useEffect, useState } from "react";

export type ThemePref = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const STORAGE_KEY = "honeypot_theme_v1";

function getSystemDark(): boolean {
  if (typeof window === "undefined" || !window.matchMedia) return true;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function getStoredPref(): ThemePref {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") return raw;
  } catch {
    // ignore
  }
  return "system";
}

export function resolveTheme(pref: ThemePref, systemDark: boolean): ResolvedTheme {
  if (pref === "system") return systemDark ? "dark" : "light";
  return pref;
}

/**
 * Smart 3-state toggle driven by a single lowkey sun/moon button:
 * - Toggles between light and dark.
 * - Whenever the chosen appearance matches the OS preference, automatically stores `"system"`
 *   so future OS appearance changes are followed seamlessly, while still displaying only the
 *   sun/moon icon (never a system/monitor icon).
 */
export function nextSmartThemePref(currentPref: ThemePref, systemDark: boolean): ThemePref {
  const currentResolved = resolveTheme(currentPref, systemDark);
  const targetResolved: ResolvedTheme = currentResolved === "dark" ? "light" : "dark";
  const targetMatchesSystem = (targetResolved === "dark") === systemDark;
  return targetMatchesSystem ? "system" : targetResolved;
}

export function applyThemeToDocument(resolved: ResolvedTheme): void {
  if (typeof document === "undefined") return;
  document.documentElement.dataset.theme = resolved;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute("content", resolved === "light" ? "#ffffff" : "#0e0f12");
  }
}

export function useTheme() {
  const [pref, setPref] = useState<ThemePref>(() => getStoredPref());
  const [systemDark, setSystemDark] = useState<boolean>(() => getSystemDark());

  const resolved = resolveTheme(pref, systemDark);

  useEffect(() => {
    applyThemeToDocument(resolved);
  }, [resolved]);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  const toggle = useCallback(() => {
    setPref((prev) => {
      const next = nextSmartThemePref(prev, getSystemDark());
      try {
        localStorage.setItem(STORAGE_KEY, next);
      } catch {
        // ignore
      }
      return next;
    });
  }, []);

  const title =
    pref === "system"
      ? resolved === "dark"
        ? "Switch to light mode (currently system dark)"
        : "Switch to dark mode (currently system light)"
      : resolved === "dark"
        ? "Switch to light mode"
        : "Switch to dark mode";

  return { pref, resolved, toggle, title };
}
