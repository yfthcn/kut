// Tema ilk boyamadan önce uygulanır (modül değil, eşzamanlı). Varsayılan koyu; açık tema yalnızca seçilince.
(function () {
  let t = 'dark';
  try { if (localStorage.getItem('kut-theme') === 'light') t = 'light'; } catch { /* depolama yok */ }
  document.documentElement.dataset.theme = t;
})();
