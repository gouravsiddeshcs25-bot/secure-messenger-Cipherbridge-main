// Light or dark. Loaded in <head>, so a saved choice is applied before the page is drawn (no flash of the wrong colours).
// Every element with data-theme-btn switches the theme. No choice yet = follow the computer's or phone's own setting.
// Used by the home page and the web app. The Mini App doesn't load this: Telegram picks light or dark there.
(function () {
    const KEY = "sm.theme";
    const MOON = "M19 14.5A7.5 7.5 0 0 1 9.5 5a7.5 7.5 0 1 0 9.5 9.5z";
    const SUN = "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6L7 7M17 17l1.4 1.4M5.6 18.4L7 17M17 7l1.4-1.4";
    const root = document.documentElement;
    const system = window.matchMedia("(prefers-color-scheme: dark)");

    function load() {
        try {
            const saved = localStorage.getItem(KEY);
            if (saved === "light" || saved === "dark") root.dataset.theme = saved;
        } catch (e) { /* storage blocked: follow the system */ }
    }
    function isDark() { return root.dataset.theme ? root.dataset.theme === "dark" : system.matches; }

    // The icon and the words say what a press will do: a moon in light mode, a sun in dark mode.
    function paint() {
        const next = isDark() ? "Light mode" : "Dark mode";
        for (const button of document.querySelectorAll("[data-theme-btn]")) {
            button.querySelector("path").setAttribute("d", isDark() ? SUN : MOON);
            button.querySelector("[data-theme-label]").textContent = next;
            button.title = next;
        }
    }

    load();
    document.addEventListener("DOMContentLoaded", paint);
    system.addEventListener("change", paint);
    window.addEventListener("pageshow", (e) => { if (e.persisted) { load(); paint(); } }); // back button: the choice may have changed
    document.addEventListener("click", (e) => {
        if (!e.target.closest("[data-theme-btn]")) return;
        root.dataset.theme = isDark() ? "light" : "dark";
        try { localStorage.setItem(KEY, root.dataset.theme); } catch (err) { /* works until the page is closed */ }
        paint();
    });
})();
