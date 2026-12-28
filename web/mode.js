// Day or night. Follows the operating system until the user picks the other one; picking the
// system's own mode again goes back to following it. Runs in <head>, before first paint.
const systemNight = matchMedia("(prefers-color-scheme: dark)");
function applyMode() {
  const saved = localStorage.getItem("staff-mode");
  const night = saved ? saved === "night" : systemNight.matches;
  document.documentElement.dataset.mode = night ? "night" : "day";
  const b = document.getElementById("btnMode");
  if (b) { b.title = "Switch to " + (night ? "day" : "night") + " mode"; b.setAttribute("aria-label", b.title); }
}
function toggleMode() {
  const night = document.documentElement.dataset.mode !== "night";
  if (night === systemNight.matches) localStorage.removeItem("staff-mode");
  else localStorage.setItem("staff-mode", night ? "night" : "day");
  applyMode();
}
systemNight.addEventListener("change", applyMode);
applyMode();
