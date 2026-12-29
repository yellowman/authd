"use strict";
const token = location.hash.slice(1);
if (token) history.replaceState(null, "", "/activate");
if (/^[A-Za-z0-9_-]{43}$/.test(token)) {
  const input = document.getElementById("invitation");
  input.value = token;
  input.type = "hidden";
  input.required = false;
  document.getElementById("invitation-field").hidden = true;
}
