const payloadElement = document.getElementById("payload");
const resultElement = document.getElementById("result");
const statusElement = document.getElementById("status");
const analyzeButton = document.getElementById("analyze");
const loadSampleButton = document.getElementById("load-sample");
const refreshHistoryButton = document.getElementById("refresh-history");
const historyElement = document.getElementById("history");
const downloadReportButton = document.getElementById("download-report");
const downloadPdfButton = document.getElementById("download-pdf");
const apiTokenElement = document.getElementById("api-token");
const uploadFileElement = document.getElementById("upload-file");
const uploadAnalyzeButton = document.getElementById("upload-analyze");
const commentsElement = document.getElementById("comments");
const commentBodyElement = document.getElementById("comment-body");
const saveCommentButton = document.getElementById("save-comment");
const loginUsernameElement = document.getElementById("login-username");
const loginPasswordElement = document.getElementById("login-password");
const loginButton = document.getElementById("login-button");
const registerFullNameElement = document.getElementById("register-full-name");
const registerUsernameElement = document.getElementById("register-username");
const registerPasswordElement = document.getElementById("register-password");
const registerButton = document.getElementById("register-button");
const currentUserElement = document.getElementById("current-user");
const logoutButton = document.getElementById("logout-button");

let lastCaseId = null;
let sessionToken = localStorage.getItem("threatAnalyzerSessionToken") || "";
let currentUser = null;

const samplePayload = {
  case_id: "case-ui-001",
  organization: "Northwind Trading",
  analyst_notes: "Unusual DNS requests triggered an outbound anomaly alert.",
  threat_description:
    "A workstation is making repeated DNS lookups to long unusual subdomains, suggesting possible DNS tunneling or command-and-control beaconing.",
  network_events: [
    {
      timestamp: "2026-03-15T09:14:00Z",
      source_ip: "10.20.4.55",
      destination_ip: "8.8.8.8",
      destination_domain: "a9ff3k2d9a.example-cdn-sync.net",
      protocol: "DNS",
      destination_port: 53,
      action: "allowed",
      bytes_sent: 412,
      bytes_received: 188,
      user: "fgarcia",
      process_name: "powershell.exe",
      event_description: "Repeated DNS queries at 30-second intervals to a rare domain."
    }
  ]
};

function setStatus(message) {
  statusElement.textContent = message;
}

function buildHeaders() {
  const headers = {};
  const token = apiTokenElement.value.trim();
  if (token) {
    headers["x-api-token"] = token;
    localStorage.setItem("threatAnalyzerApiToken", token);
  } else {
    localStorage.removeItem("threatAnalyzerApiToken");
  }
  if (sessionToken) {
    headers.Authorization = `Bearer ${sessionToken}`;
  }
  return headers;
}

function updateCurrentUserUI() {
  currentUserElement.textContent = currentUser
    ? `Signed in as ${currentUser.full_name} (@${currentUser.username})`
    : "Not signed in";
}

async function refreshCurrentUser() {
  try {
    const response = await fetch("/auth/me", { headers: buildHeaders() });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.detail || "Could not load current user");
    }
    currentUser = body;
  } catch {
    currentUser = null;
  }
  updateCurrentUserUI();
}

async function loadHistory() {
  try {
    const response = await fetch("/cases", { headers: buildHeaders() });
    const cases = await response.json();
    if (!response.ok) {
      throw new Error(cases.detail || "Could not load case history");
    }

    if (cases.length === 0) {
      historyElement.innerHTML = "<div class='history-card'><p class='history-meta'>No saved cases yet.</p></div>";
      return;
    }

    historyElement.innerHTML = "";
    for (const item of cases) {
      const card = document.createElement("article");
      card.className = "history-card";
      card.innerHTML = `
        <h3>${item.case_id}</h3>
        <p class="history-meta">${item.threat_type} • ${item.severity} • risk ${item.risk_score.toFixed(1)} • confidence ${item.confidence.toFixed(2)}</p>
        <p>${item.summary}</p>
      `;
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "View";
      button.addEventListener("click", async () => {
        const caseResponse = await fetch(`/cases/${item.case_id}`, { headers: buildHeaders() });
        const body = await caseResponse.json();
        if (!caseResponse.ok) {
          throw new Error(body.detail || "Could not load case");
        }
        resultElement.textContent = JSON.stringify(body, null, 2);
        lastCaseId = item.case_id;
        setStatus(`Loaded ${item.case_id}`);
        await loadComments();
      });
      card.appendChild(button);
      historyElement.appendChild(card);
    }
  } catch (error) {
    historyElement.innerHTML = `<div class='history-card'><p class='history-meta'>${error.message}</p></div>`;
  }
}

async function loadComments() {
  if (!lastCaseId) {
    commentsElement.innerHTML = "<div class='history-card'><p class='history-meta'>Select a case to view comments.</p></div>";
    return;
  }

  try {
    const response = await fetch(`/cases/${lastCaseId}/comments`, { headers: buildHeaders() });
    const comments = await response.json();
    if (!response.ok) {
      throw new Error(comments.detail || "Could not load comments");
    }

    if (comments.length === 0) {
      commentsElement.innerHTML = "<div class='history-card'><p class='history-meta'>No comments yet for this case.</p></div>";
      return;
    }

    commentsElement.innerHTML = "";
    for (const item of comments) {
      const card = document.createElement("article");
      card.className = "history-card";
      card.innerHTML = `
        <h3>${item.author}</h3>
        <p class="history-meta">${new Date(item.created_at).toLocaleString()}</p>
        <p>${item.body}</p>
      `;
      commentsElement.appendChild(card);
    }
  } catch (error) {
    commentsElement.innerHTML = `<div class='history-card'><p class='history-meta'>${error.message}</p></div>`;
  }
}

loadSampleButton.addEventListener("click", () => {
  payloadElement.value = JSON.stringify(samplePayload, null, 2);
  setStatus("Sample loaded");
});

analyzeButton.addEventListener("click", async () => {
  let payload;
  try {
    payload = JSON.parse(payloadElement.value);
  } catch (error) {
    setStatus("Invalid JSON");
    resultElement.textContent = `Could not parse JSON: ${error.message}`;
    return;
  }

  setStatus("Analyzing...");
  resultElement.textContent = "Running analysis...";

  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...buildHeaders() },
      body: JSON.stringify(payload)
    });

    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.detail || "Request failed");
    }

    resultElement.textContent = JSON.stringify(body, null, 2);
    lastCaseId = body.case_id;
    setStatus("Analysis complete");
    await loadHistory();
    await loadComments();
  } catch (error) {
    resultElement.textContent = `Error: ${error.message}`;
    setStatus("Analysis failed");
  }
});

refreshHistoryButton.addEventListener("click", loadHistory);

uploadAnalyzeButton.addEventListener("click", async () => {
  const file = uploadFileElement.files[0];
  if (!file) {
    setStatus("Choose a JSON or CSV file first");
    return;
  }

  const formData = new FormData();
  formData.append("file", file);

  try {
    setStatus("Uploading...");
    const response = await fetch("/upload", {
      method: "POST",
      headers: buildHeaders(),
      body: formData
    });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.detail || "Upload failed");
    }
    payloadElement.value = JSON.stringify(body, null, 2);
    resultElement.textContent = JSON.stringify(body, null, 2);
    lastCaseId = body.case_id;
    setStatus("Upload analysis complete");
    await loadHistory();
    await loadComments();
  } catch (error) {
    resultElement.textContent = `Error: ${error.message}`;
    setStatus("Upload failed");
  }
});

downloadReportButton.addEventListener("click", async () => {
  if (!lastCaseId) {
    setStatus("No analyzed case to export");
    return;
  }

  try {
    const response = await fetch(`/cases/${lastCaseId}/report`, { headers: buildHeaders() });
    const report = await response.text();
    if (!response.ok) {
      throw new Error(report || "Could not export report");
    }

    const blob = new Blob([report], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${lastCaseId}-report.md`;
    anchor.click();
    URL.revokeObjectURL(url);
    setStatus("Report downloaded");
  } catch (error) {
    resultElement.textContent = `Error: ${error.message}`;
    setStatus("Report export failed");
  }
});

downloadPdfButton.addEventListener("click", async () => {
  if (!lastCaseId) {
    setStatus("No analyzed case to export");
    return;
  }

  try {
    const response = await fetch(`/cases/${lastCaseId}/report.pdf`, { headers: buildHeaders() });
    if (!response.ok) {
      const message = await response.text();
      throw new Error(message || "Could not export PDF");
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${lastCaseId}-report.pdf`;
    anchor.click();
    URL.revokeObjectURL(url);
    setStatus("PDF downloaded");
  } catch (error) {
    resultElement.textContent = `Error: ${error.message}`;
    setStatus("PDF export failed");
  }
});

saveCommentButton.addEventListener("click", async () => {
  if (!lastCaseId) {
    setStatus("Analyze or load a case first");
    return;
  }
  if (!sessionToken && !apiTokenElement.value.trim()) {
    setStatus("Sign in as an analyst or provide the API token");
    return;
  }

  const body = commentBodyElement.value.trim();
  if (!body) {
    setStatus("Comment body is required");
    return;
  }

  try {
    const response = await fetch(`/cases/${lastCaseId}/comments`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...buildHeaders() },
      body: JSON.stringify({ body })
    });
    const saved = await response.json();
    if (!response.ok) {
      throw new Error(saved.detail || "Could not save comment");
    }
    commentBodyElement.value = "";
    setStatus("Comment saved");
    await loadComments();
  } catch (error) {
    setStatus("Comment save failed");
    resultElement.textContent = `Error: ${error.message}`;
  }
});

loginButton.addEventListener("click", async () => {
  const username = loginUsernameElement.value.trim();
  const password = loginPasswordElement.value;
  if (!username || !password) {
    setStatus("Username and password are required");
    return;
  }

  try {
    const response = await fetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password })
    });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.detail || "Login failed");
    }
    sessionToken = body.token;
    currentUser = body.user;
    localStorage.setItem("threatAnalyzerSessionToken", sessionToken);
    updateCurrentUserUI();
    loginPasswordElement.value = "";
    setStatus("Signed in");
    await loadHistory();
    await loadComments();
  } catch (error) {
    setStatus("Login failed");
    resultElement.textContent = `Error: ${error.message}`;
  }
});

registerButton.addEventListener("click", async () => {
  const fullName = registerFullNameElement.value.trim();
  const username = registerUsernameElement.value.trim();
  const password = registerPasswordElement.value;
  if (!fullName || !username || !password) {
    setStatus("Name, username, and password are required");
    return;
  }

  try {
    const response = await fetch("/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ full_name: fullName, username, password })
    });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.detail || "Registration failed");
    }
    sessionToken = body.token;
    currentUser = body.user;
    localStorage.setItem("threatAnalyzerSessionToken", sessionToken);
    updateCurrentUserUI();
    registerPasswordElement.value = "";
    setStatus("Account created");
    await loadHistory();
    await loadComments();
  } catch (error) {
    setStatus("Registration failed");
    resultElement.textContent = `Error: ${error.message}`;
  }
});

logoutButton.addEventListener("click", async () => {
  try {
    await fetch("/auth/logout", { method: "POST", headers: buildHeaders() });
  } finally {
    sessionToken = "";
    currentUser = null;
    localStorage.removeItem("threatAnalyzerSessionToken");
    updateCurrentUserUI();
    setStatus("Signed out");
  }
});

payloadElement.value = JSON.stringify(samplePayload, null, 2);
apiTokenElement.value = localStorage.getItem("threatAnalyzerApiToken") || "";
updateCurrentUserUI();
loadHistory();
loadComments();
refreshCurrentUser();
