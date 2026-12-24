/* Run before stylesheets so a saved theme is applied without a flash. */
(function () {
  var key = 'authguard.theme.v1';
  window.AuthGuardTheme = { storageKey: key };
  try {
    var saved = window.localStorage.getItem(key);
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.dataset.theme = saved;
    }
  } catch (_) {
    /* Keep the safe default from the HTML when storage is unavailable. */
  }
})();
