const key = document.querySelector("#key");
const status = document.querySelector("#status");
const output = document.querySelector("#output");
const actionForm = document.querySelector("#action");

async function request(path, body) {
  const response = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { Authorization: `Bearer ${key.value}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await response.json();
  output.textContent = JSON.stringify(result, null, 2);
  status.textContent = `HTTP ${response.status}`;
  return response.ok ? result : null;
}

function handle(form, submit) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!key.reportValidity()) return;
    const buttons = [...document.querySelectorAll("form button")];
    buttons.forEach((button) => { button.disabled = true; });
    status.textContent = "Sending request…";
    output.textContent = "";
    try {
      await submit(new FormData(form), event.submitter);
    } catch {
      status.textContent = "The API request failed. Check connectivity and try again.";
    } finally {
      buttons.forEach((button) => { button.disabled = false; });
    }
  });
}

handle(document.querySelector("#create"), async (data) => {
  const contract = await request("/v1/contracts", {
    goal: data.get("goal"),
    allow_resolution: data.has("allow_resolution"),
  });
  if (contract) actionForm.elements.contract.value = contract.id;
});

handle(actionForm, async (data, button) => {
  const contract = encodeURIComponent(data.get("contract").trim());
  const base = `/v1/contracts/${contract}`;
  if (button?.value === "evidence") {
    await request(`${base}/evidence`);
  } else {
    await request(`${base}/actions`, {
      operation_id: crypto.randomUUID(),
      action: data.get("action"),
    });
  }
});
