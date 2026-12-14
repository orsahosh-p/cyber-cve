"use strict";

const path = document.getElementById("path");
if (path) path.textContent = location.pathname;
document.getElementById("corner").append(Theme.button());
