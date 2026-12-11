const csrf = document.querySelector('meta[name="csrf-token"]').content;
const result = document.getElementById("result");

// Send a request to the vault API and return {ok, status, data}.
async function api(method, url, form) {
  const response = await fetch(url, {
    method: method,
    headers: { "X-CSRF-Token": csrf },
    body: form ? new FormData(form) : undefined,
    credentials: "same-origin",
  });
  let data = null;
  if (response.status !== 204) {
    try { data = await response.json(); } catch (e) { data = { error: "Unexpected response" }; }
  }
  return { ok: response.ok, status: response.status, data: data };
}

// Write text into the result box, green for success, red for errors.
// textContent never runs HTML or scripts.
function show(text, ok) {
  if (!result) return;
  result.textContent = text;
  result.className = ok ? "success" : "error";
}

const MESSAGES = {
  400: "Invalid input: names use lowercase letters, digits, _ . - (max 64 characters).",
  401: "Your session has expired or you are not logged in. Please log in again.",
  403: "Access denied: your role does not allow this action.",
  404: "Not found: the secret does not exist or has expired.",
  413: "Too large: the value exceeds the size limit.",
  429: "Too many requests: please wait a moment and try again.",
};

function showError(r) {
  const detail = MESSAGES[r.status] || (r.data && r.data.error) || "Request failed";
  show("Error " + r.status + ": " + detail, false);
}

// Run handler when the form with this id is submitted.
function onSubmit(id, handler) {
  const form = document.getElementById(id);
  if (!form) return;
  form.addEventListener("submit", function (event) {
    event.preventDefault();          // stop the browser reloading the page
    handler(form);
  });
}

onSubmit("login-form", async function (form) {
  const r = await api("POST", "/login", form);
  if (r.ok) {
    location.reload();               // shows the logged-in view and picks up the new CSRF token
  } else {
    document.getElementById("login-error").textContent = "Login failed";
  }
});

onSubmit("logout-form", async function () {
  await api("POST", "/logout");
  location.reload();
});

onSubmit("lookup-form", async function (form) {
  const r = await api("POST", "/api/secrets/lookup", form);
  if (r.ok) show(r.data.name + ": " + r.data.value, true);
  else showError(r);
});

onSubmit("store-form", async function (form) {
  const r = await api("POST", "/api/secrets", form);
  if (r.ok) {
    const hours = Math.round(r.data.ttl_seconds / 3600);
    show("Stored " + r.data.name + " (expires in " + hours + " hour" + (hours === 1 ? "" : "s") + ")", true);
    form.reset();                    // clear the value from the page
  } else {
    showError(r);
  }
});

onSubmit("search-form", async function () {
  const q = document.getElementById("search-q").value;
  const r = await api("GET", "/api/secrets?q=" + encodeURIComponent(q));
  if (!r.ok) return showError(r);
  const lines = r.data.results.map(function (s) {
    return s.name + "   owner=" + s.owner + "   expires=" + s.expires_utc;
  });
  show(lines.length ? lines.join("\n") : "No matches", true);
});

onSubmit("delete-form", async function (form) {
  const name = form.elements["name"].value;
  if (!confirm('Delete "' + name + '"? This cannot be undone.')) return;
  const r = await api("DELETE", "/api/secrets/" + encodeURIComponent(name));
  if (r.status === 204) {
    show("Deleted " + name, true);
    form.reset();
  } else {
    showError(r);
  }
});
