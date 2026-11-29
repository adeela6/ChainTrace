// Login page: sends the username and password, then opens the dashboard.

import { clearError, login, showError } from "./api.js";

const form = document.getElementById("login-form");
const errorBox = document.getElementById("login-error");
const button = form.querySelector("button");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(errorBox);
  button.disabled = true;
  button.textContent = "Signing in…";

  try {
    await login(form.username.value.trim(), form.password.value);
    window.location.assign("dashboard.html");
  } catch (error) {
    // Clear the password so it isn't left on screen, and let the user retry.
    form.password.value = "";
    showError(errorBox, error);
    form.password.focus();
    button.disabled = false;
    button.textContent = "Sign in";
  }
});
