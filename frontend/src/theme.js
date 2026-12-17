// Chart colours are read from the CSS variables in index.css,
// so the theme stays defined in one place.

export function cssVar(name, fallback = "#888") {
  if (typeof window === "undefined") return fallback;
  const value = getComputedStyle(document.documentElement)
    .getPropertyValue(name)
    .trim();
  return value || fallback;
}

export function chartPalette() {
  return {
    series: ["--chart-1", "--chart-2", "--chart-3", "--chart-4", "--chart-5"].map(
      (v) => cssVar(v)
    ),
    grid: cssVar("--chart-grid"),
    axis: cssVar("--color-text-muted"),
    critical: cssVar("--color-critical"),
    high: cssVar("--color-high"),
    medium: cssVar("--color-medium"),
    low: cssVar("--color-low"),
    success: cssVar("--color-success"),
    accent: cssVar("--color-accent"),
  };
}

// Format a number of seconds as "45 seconds" or "12:05"
export function formatDuration(totalSeconds) {
  const s = Math.max(0, Math.ceil(totalSeconds));
  if (s < 60) return `${s} second${s === 1 ? "" : "s"}`;
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = String(s % 60).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${sec}` : `${m}:${sec}`;
}

export function formatDateTime(value) {
  return value ? new Date(value).toLocaleString() : "—";
}
