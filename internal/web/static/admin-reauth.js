"use strict";

const warning = document.getElementById("admin-reauth");
if (warning?.hidden) {
  const navigation = performance.getEntriesByType("navigation")[0];
  const elapsed = navigation ? performance.now() - navigation.responseStart : 0;
  const expires = Date.now() + Number(warning.dataset.remainingMs) - elapsed;
  let timer;

  function showWhenExpired() {
    clearTimeout(timer);
    const remaining = expires - Date.now();
    if (remaining <= 0) {
      warning.hidden = false;
    } else {
      timer = setTimeout(showWhenExpired, remaining);
    }
  }

  window.addEventListener("pageshow", showWhenExpired);
  document.addEventListener("visibilitychange", showWhenExpired);
  showWhenExpired();
}
