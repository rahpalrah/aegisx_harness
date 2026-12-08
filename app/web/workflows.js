import { configureSignIn } from "./signin.js";

const form = document.querySelector("form");
const { key, workflow, role, goal } = form.elements;
const status = document.querySelector("#status");
const result = document.querySelector("#result");
const root = "/v2/workflows";
let reviewed = null;
let pendingCommand = null;

document.querySelector("#reviewer").style.display = "none";
role.addEventListener("change", () => {
  key.value = "";
  reviewed = null;
  result.textContent = "";
  const reviewer = role.value === "reviewer";
  document.querySelector("#operator").style.display = reviewer ? "none" : "flex";
  const controls = document.querySelector("#reviewer");
  controls.hidden = !reviewer;
  controls.style.display = reviewer ? "flex" : "none";
});

configureSignIn({ key, role, status }).catch((error) => {
  status.textContent = error.message;
});

async function call(path, body) {
  const response = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { Authorization: `Bearer ${key.value}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (response.status >= 500) throw new Error("Server unavailable. Retry the same command to reconcile its result.");
  if (!response.ok) {
    if (pendingCommand?.endpoint === path) pendingCommand = null;
    throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`);
  }
  return data;
}

async function execute(action) {
  if (action === "create") {
    const row = await call(root, {
      objective: "Inspect and resolve the synthetic incident",
      allow_resolution: true,
      goals: [
        { id: "inspect", instruction: "Read the current incident state", action: "read_incident" },
        { id: "resolve", instruction: "Resolve after inspection", action: "resolve_incident", requires: ["inspect"] },
      ],
    });
    workflow.value = row.id;
    return row;
  }
  if (!workflow.value.trim()) throw new Error("Enter a workflow ID.");
  const path = `${root}/${encodeURIComponent(workflow.value.trim())}`;
  const reviewMode = role.value === "reviewer";
  if (action === "load") {
    const row = await call(reviewMode ? `${path}/review-context` : path);
    if (reviewMode) reviewed = row;
    return row;
  }
  if (action === "events") return call(`${path}/events`);
  if (action === "context") return call(`${path}/context/${goal.value}`);

  const fingerprint = JSON.stringify([path, role.value, action, goal.value]);
  if (pendingCommand?.fingerprint !== fingerprint) {
    if (reviewMode && (reviewed?.id !== workflow.value.trim() || !reviewed.pending)) {
      throw new Error("Load the pending proposal before reviewing it.");
    }
    const snapshot = reviewMode ? reviewed : await call(path);
    const body = { request_id: crypto.randomUUID(), expected_revision: snapshot.revision };
    let endpoint = `${path}/terminate`;
    if (action === "propose") {
      endpoint = `${path}/proposals`;
      body.goal_id = goal.value;
      body.action = goal.value === "inspect" ? "read_incident" : "resolve_incident";
    }
    if (reviewMode) {
      endpoint = `${path}/reviews`;
      body.proposal_id = reviewed.pending.request_id;
      body.verdict = action;
    }
    pendingCommand = { fingerprint, endpoint, body };
  }
  const event = await call(pendingCommand.endpoint, pendingCommand.body);
  pendingCommand = null;
  if (reviewMode) reviewed = null;
  return event;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!event.submitter) return;
  const controls = [...form.elements];
  controls.forEach((control) => { control.disabled = true; });
  status.textContent = "Sending request…";
  result.textContent = "";
  try {
    result.textContent = JSON.stringify(await execute(event.submitter.value), null, 2);
    status.textContent = "Request completed";
  } catch (error) {
    status.textContent = error.message;
  } finally {
    controls.forEach((control) => { control.disabled = false; });
  }
});
