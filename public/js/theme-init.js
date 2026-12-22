(function () {
  var key = 'sentinelx-theme';
  var theme = 'dark';
  try {
    var saved = window.localStorage.getItem(key);
    if (saved === 'light' || saved === 'dark') {
      theme = saved;
    }
  } catch (_err) {
    theme = 'dark';
  }
  document.documentElement.setAttribute('data-theme', theme);
})();
