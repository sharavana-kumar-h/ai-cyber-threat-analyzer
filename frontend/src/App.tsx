import { ChangeEvent, useEffect, useState } from "react";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

type UserRole = "admin" | "analyst";

type AnalystUser = {
  user_id: number;
  username: string;
  full_name: string;
  role: UserRole;
  created_at: string;
};

type CaseListItem = {
  case_id: string;
  created_at: string;
  summary: string;
  threat_type: string;
  severity: string;
  risk_score: number;
  status: string;
  confidence: number;
};

type AnalystComment = {
  comment_id: number;
  case_id: string;
  author: string;
  body: string;
  created_at: string;
};

const samplePayload = JSON.stringify(
  {
    case_id: "react-ui-001",
    organization: "Northwind Trading",
    analyst_notes: "Outbound anomaly alert triggered by unusual DNS traffic.",
    threat_description:
      "Repeated DNS lookups to long unusual subdomains may indicate DNS tunneling or command-and-control beaconing.",
    network_events: [
      {
        timestamp: "2026-03-15T09:14:00Z",
        source_ip: "10.20.4.55",
        destination_ip: "8.8.8.8",
        destination_domain: "a9ff3k2d9a.example-cdn-sync.net",
        protocol: "DNS",
        destination_port: 53,
        process_name: "powershell.exe",
        event_description: "Repeated DNS queries at 30-second intervals to a rare domain."
      }
    ]
  },
  null,
  2
);

function App() {
  const [payload, setPayload] = useState(samplePayload);
  const [status, setStatus] = useState("Ready");
  const [sessionToken, setSessionToken] = useState(localStorage.getItem("threatAnalyzerSessionToken") ?? "");
  const [apiToken, setApiToken] = useState(localStorage.getItem("threatAnalyzerApiToken") ?? "");
  const [user, setUser] = useState<AnalystUser | null>(null);
  const [cases, setCases] = useState<CaseListItem[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>("");
  const [result, setResult] = useState<string>("Run an analysis to see structured output.");
  const [comments, setComments] = useState<AnalystComment[]>([]);
  const [commentBody, setCommentBody] = useState("");
  const [loginForm, setLoginForm] = useState({ username: "", password: "" });
  const [registerForm, setRegisterForm] = useState({ full_name: "", username: "", password: "" });
  const [users, setUsers] = useState<AnalystUser[]>([]);

  const headers = (json = false) => {
    const outgoing: Record<string, string> = {};
    if (json) outgoing["Content-Type"] = "application/json";
    if (apiToken.trim()) outgoing["x-api-token"] = apiToken.trim();
    if (sessionToken) outgoing.Authorization = `Bearer ${sessionToken}`;
    return outgoing;
  };

  const apiUrl = (path: string) => `${API_BASE_URL}${path}`;

  useEffect(() => {
    localStorage.setItem("threatAnalyzerApiToken", apiToken);
  }, [apiToken]);

  useEffect(() => {
    if (sessionToken) {
      localStorage.setItem("threatAnalyzerSessionToken", sessionToken);
    } else {
      localStorage.removeItem("threatAnalyzerSessionToken");
    }
  }, [sessionToken]);

  useEffect(() => {
    void refreshCurrentUser();
    void refreshCases();
  }, []);

  useEffect(() => {
    if (selectedCaseId) {
      void loadComments(selectedCaseId);
    } else {
      setComments([]);
    }
  }, [selectedCaseId]);

  async function refreshCurrentUser() {
    try {
      const response = await fetch(apiUrl("/auth/me"), { headers: headers() });
      const body = await response.json();
      setUser(body);
      if (body?.role === "admin") {
        void refreshUsers();
      }
    } catch {
      setUser(null);
    }
  }

  async function refreshCases() {
    try {
      const response = await fetch(apiUrl("/cases"), { headers: headers() });
      if (!response.ok) return;
      const body = await response.json();
      setCases(body);
    } catch {
      setCases([]);
    }
  }

  async function refreshUsers() {
    try {
      const response = await fetch(apiUrl("/admin/users"), { headers: headers() });
      if (!response.ok) return;
      const body = await response.json();
      setUsers(body);
    } catch {
      setUsers([]);
    }
  }

  async function loadCase(caseId: string) {
    const response = await fetch(apiUrl(`/cases/${caseId}`), { headers: headers() });
    const body = await response.json();
    if (!response.ok) throw new Error(body.detail || "Could not load case");
    setSelectedCaseId(caseId);
    setResult(JSON.stringify(body, null, 2));
  }

  async function loadComments(caseId: string) {
    const response = await fetch(apiUrl(`/cases/${caseId}/comments`), { headers: headers() });
    const body = await response.json();
    if (!response.ok) {
      setComments([]);
      return;
    }
    setComments(body);
  }

  async function handleAnalyze() {
    try {
      setStatus("Analyzing...");
      const parsed = JSON.parse(payload);
      const response = await fetch(apiUrl("/analyze"), {
        method: "POST",
        headers: headers(true),
        body: JSON.stringify(parsed)
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.detail || "Analysis failed");
      setResult(JSON.stringify(body, null, 2));
      setSelectedCaseId(body.case_id);
      setStatus("Analysis complete");
      await refreshCases();
      await loadComments(body.case_id);
    } catch (error) {
      setStatus("Analysis failed");
      setResult(String(error));
    }
  }

  async function handleUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    const formData = new FormData();
    formData.append("file", file);
    const response = await fetch(apiUrl("/upload"), { method: "POST", headers: headers(), body: formData });
    const body = await response.json();
    if (!response.ok) {
      setResult(body.detail || "Upload failed");
      return;
    }
    setResult(JSON.stringify(body, null, 2));
    setSelectedCaseId(body.case_id);
    setStatus("Upload analysis complete");
    await refreshCases();
    await loadComments(body.case_id);
  }

  async function handleLogin() {
    const response = await fetch(apiUrl("/auth/login"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(loginForm)
    });
    const body = await response.json();
    if (!response.ok) {
      setStatus(body.detail || "Login failed");
      return;
    }
    setSessionToken(body.token);
    setUser(body.user);
    setLoginForm({ username: "", password: "" });
    setStatus("Signed in");
    await refreshCases();
    if (body.user.role === "admin") await refreshUsers();
  }

  async function handleRegister() {
    const response = await fetch(apiUrl("/auth/register"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(registerForm)
    });
    const body = await response.json();
    if (!response.ok) {
      setStatus(body.detail || "Registration failed");
      return;
    }
    setSessionToken(body.token);
    setUser(body.user);
    setRegisterForm({ full_name: "", username: "", password: "" });
    setStatus("Account created");
  }

  async function handleLogout() {
    await fetch(apiUrl("/auth/logout"), { method: "POST", headers: headers() });
    setSessionToken("");
    setUser(null);
    setUsers([]);
    setStatus("Signed out");
  }

  async function handleComment() {
    if (!selectedCaseId) return;
    const response = await fetch(apiUrl(`/cases/${selectedCaseId}/comments`), {
      method: "POST",
      headers: headers(true),
      body: JSON.stringify({ body: commentBody })
    });
    const body = await response.json();
    if (!response.ok) {
      setStatus(body.detail || "Could not save comment");
      return;
    }
    setCommentBody("");
    await loadComments(selectedCaseId);
    setStatus("Comment saved");
  }

  async function handleRoleChange(userId: number, role: UserRole) {
    const response = await fetch(apiUrl(`/admin/users/${userId}/role`), {
      method: "PATCH",
      headers: headers(true),
      body: JSON.stringify({ role })
    });
    if (!response.ok) {
      setStatus("Role update failed");
      return;
    }
    await refreshUsers();
    setStatus("Role updated");
  }

  async function handleDeleteCase(caseId: string) {
    const response = await fetch(apiUrl(`/cases/${caseId}`), { method: "DELETE", headers: headers() });
    if (!response.ok) {
      setStatus("Delete failed");
      return;
    }
    if (selectedCaseId === caseId) {
      setSelectedCaseId("");
      setResult("Run an analysis to see structured output.");
      setComments([]);
    }
    await refreshCases();
    setStatus("Case deleted");
  }

  function download(url: string, filename: string) {
    void (async () => {
      const response = await fetch(apiUrl(url), { headers: headers() });
      if (!response.ok) {
        setStatus("Download failed");
        return;
      }
      const blob = await response.blob();
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = filename;
      link.click();
      URL.revokeObjectURL(objectUrl);
    })();
  }

  return (
    <div className="app-shell">
      <header className="hero">
        <p className="eyebrow">Threat Analyzer Console</p>
        <h1>Multi-agent cyber triage with analyst accounts and admin controls.</h1>
        <p className="lede">Use the FastAPI backend for analysis, storage, comments, reports, and role-based access.</p>
      </header>

      <section className="auth-grid card">
        <div>
          <h2>Login</h2>
          <div className="row">
            <input placeholder="Username" value={loginForm.username} onChange={(e) => setLoginForm({ ...loginForm, username: e.target.value })} />
            <input placeholder="Password" type="password" value={loginForm.password} onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })} />
            <button onClick={handleLogin}>Login</button>
          </div>
        </div>
        <div>
          <h2>Register</h2>
          <div className="row">
            <input placeholder="Full name" value={registerForm.full_name} onChange={(e) => setRegisterForm({ ...registerForm, full_name: e.target.value })} />
            <input placeholder="Username" value={registerForm.username} onChange={(e) => setRegisterForm({ ...registerForm, username: e.target.value })} />
            <input placeholder="Password" type="password" value={registerForm.password} onChange={(e) => setRegisterForm({ ...registerForm, password: e.target.value })} />
            <button onClick={handleRegister}>Create</button>
          </div>
        </div>
        <div className="row">
          <input placeholder="Optional API token" value={apiToken} onChange={(e) => setApiToken(e.target.value)} />
          <div className="identity">{user ? `Signed in as ${user.full_name} (${user.role})` : "Not signed in"}</div>
          <button onClick={handleLogout}>Logout</button>
        </div>
      </section>

      <section className="workspace">
        <div className="card">
          <div className="panel-header">
            <h2>Input</h2>
            <div className="row">
              <button onClick={() => setPayload(samplePayload)}>Load Sample</button>
              <label className="upload">
                Upload
                <input type="file" accept=".json,.csv" onChange={handleUpload} />
              </label>
            </div>
          </div>
          <textarea value={payload} onChange={(e) => setPayload(e.target.value)} />
          <div className="panel-footer">
            <button onClick={handleAnalyze}>Analyze</button>
            <span>{status}</span>
          </div>
        </div>

        <div className="card">
          <div className="panel-header">
            <h2>Result</h2>
            <div className="row">
              <button disabled={!selectedCaseId} onClick={() => download(`/cases/${selectedCaseId}/report`, `${selectedCaseId}-report.md`)}>Markdown</button>
              <button disabled={!selectedCaseId} onClick={() => download(`/cases/${selectedCaseId}/report.pdf`, `${selectedCaseId}-report.pdf`)}>PDF</button>
            </div>
          </div>
          <pre>{result}</pre>
        </div>
      </section>

      <section className="workspace">
        <div className="card">
          <div className="panel-header">
            <h2>Saved Cases</h2>
            <button onClick={() => void refreshCases()}>Refresh</button>
          </div>
          <div className="stack">
            {cases.map((item) => (
              <article key={item.case_id} className="list-card">
                <h3>{item.case_id}</h3>
                <p>{item.summary}</p>
                <small>{item.threat_type} • {item.severity} • risk {item.risk_score.toFixed(1)} • confidence {item.confidence.toFixed(2)}</small>
                <div className="row">
                  <button onClick={() => void loadCase(item.case_id)}>Open</button>
                  {user?.role === "admin" && <button onClick={() => void handleDeleteCase(item.case_id)}>Delete</button>}
                </div>
              </article>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="panel-header">
            <h2>Comments</h2>
          </div>
          <div className="stack">
            {comments.map((comment) => (
              <article key={comment.comment_id} className="list-card">
                <h3>{comment.author}</h3>
                <small>{new Date(comment.created_at).toLocaleString()}</small>
                <p>{comment.body}</p>
              </article>
            ))}
          </div>
          <div className="comment-box">
            <textarea placeholder="Add analyst note" value={commentBody} onChange={(e) => setCommentBody(e.target.value)} />
            <button onClick={handleComment}>Save Comment</button>
          </div>
        </div>
      </section>

      {user?.role === "admin" && (
        <section className="card">
          <div className="panel-header">
            <h2>User Management</h2>
            <button onClick={() => void refreshUsers()}>Refresh</button>
          </div>
          <div className="stack">
            {users.map((entry) => (
              <article key={entry.user_id} className="list-card horizontal">
                <div>
                  <h3>{entry.full_name}</h3>
                  <small>@{entry.username} • {entry.role}</small>
                </div>
                <div className="row">
                  <button onClick={() => void handleRoleChange(entry.user_id, "analyst")}>Make Analyst</button>
                  <button onClick={() => void handleRoleChange(entry.user_id, "admin")}>Make Admin</button>
                </div>
              </article>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

export default App;
