// Applies the saved light/dark choice before first paint (no flash).
(function () {
  try {
    var p = JSON.parse(localStorage.getItem('selrace:v1') || '{}').prefs || {};
    if (p.theme === 'light' || p.theme === 'dark') document.documentElement.setAttribute('data-theme', p.theme);
  } catch (e) { /* ignore */ }
})();
