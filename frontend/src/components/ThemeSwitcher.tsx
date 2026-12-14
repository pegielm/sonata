import { setTheme, useTheme } from "../theme";
import { Icon } from "./icons";

/** The redesigned shell has one coherent light/dark system, so theme switching is a direct action. */
export function ThemeSwitcher() {
  const active = useTheme();
  const dark = active === "dark";

  return (
    <button
      className="theme-btn"
      onClick={() => setTheme(dark ? "light" : "dark")}
      title={`Switch to ${dark ? "light" : "dark"} mode`}
      aria-label={`Switch to ${dark ? "light" : "dark"} mode`}
    >
      <Icon name={dark ? "sun" : "moon"} size={15} />
    </button>
  );
}
