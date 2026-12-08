const transactionKey = "aegisx-entra-pkce";

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function configureSignIn({ key, role, status }) {
  const response = await fetch("/auth/browser");
  if (!response.ok) throw new Error("Microsoft sign-in configuration is unavailable.");
  const config = await response.json();
  if (!config.enabled) return;

  const signIn = document.querySelector("#signin");
  const redirect = new URL("/workflows", location.origin).href;
  signIn.hidden = false;
  signIn.addEventListener("click", async () => {
    try {
      const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const state = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      sessionStorage.setItem(transactionKey, JSON.stringify({ verifier, state, role: role.value }));
      const params = new URLSearchParams({
        client_id: config.client_id, response_type: "code", redirect_uri: redirect, scope: config.scope,
        code_challenge: base64url(new Uint8Array(hash)), code_challenge_method: "S256",
        state, prompt: "select_account",
      });
      location.assign(`${config.authority}/authorize?${params}`);
    } catch {
      status.textContent = "Could not start Microsoft sign-in.";
    }
  });

  const params = new URLSearchParams(location.search);
  if (!params.has("code") && !params.has("error")) return;
  history.replaceState(null, "", redirect);
  const saved = sessionStorage.getItem(transactionKey);
  sessionStorage.removeItem(transactionKey);
  const transaction = saved ? JSON.parse(saved) : null;
  if (!transaction || params.get("state") !== transaction.state || !params.has("code")) {
    throw new Error("Microsoft sign-in did not complete. Start sign-in again.");
  }
  role.value = transaction.role;
  role.dispatchEvent(new Event("change"));
  const tokenResponse = await fetch(`${config.authority}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code", client_id: config.client_id, redirect_uri: redirect,
      scope: config.scope, code: params.get("code"), code_verifier: transaction.verifier,
    }),
  });
  const token = await tokenResponse.json();
  if (!tokenResponse.ok || typeof token.access_token !== "string") {
    throw new Error("Microsoft could not issue an AegisX access token.");
  }
  key.value = token.access_token;
  status.textContent = "Signed in. AegisX checks your role when you submit a request.";
}
