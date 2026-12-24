import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Shield, Activity, AlertTriangle, Ban, KeyRound, LogOut, RefreshCw, Play, CheckCircle2, XCircle, ShieldCheck, Zap, Download } from "lucide-react";
import "./style.css";

function normalizeApiUrl(value) {
  const trimmed = String(value || "").trim().replace(/\/$/, "");
  if (!trimmed) return "";
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}

const configuredApi = normalizeApiUrl(import.meta.env.VITE_API_URL);
const savedApi = normalizeApiUrl(localStorage.getItem("apiShieldApi"));
function getDeviceId() {
  const savedId = localStorage.getItem("apiShieldDeviceId");
  if (savedId && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(savedId)) return savedId;
  const bytes = new Uint8Array(16);
  window.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  const deviceId = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  localStorage.setItem("apiShieldDeviceId", deviceId);
  return deviceId;
}
const deviceId = getDeviceId();
const isLocalHost = ["localhost", "127.0.0.1", "0.0.0.0"].includes(window.location.hostname);
const isLocalDevelopment = isLocalHost || window.location.port === "5173" || window.location.port === "4173";
const savedApiIsLocal = /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)(?::|\/|$)/i.test(savedApi);
const defaultApi = configuredApi || (savedApi && !savedApiIsLocal ? savedApi : "")
  || (isLocalDevelopment
    ? `${isLocalHost ? "http://localhost" : `http://${window.location.hostname}`}:5000`
    : window.location.origin);
function App() {
  const [api, setApi] = useState(defaultApi);
  const [token, setToken] = useState(localStorage.getItem("apiShieldToken") || "");
  const [email, setEmail] = useState("admin@apishield.dev");
  const [password, setPassword] = useState("Shield@123");
  const [error, setError] = useState("");
  const [data, setData] = useState(null);
  const [events, setEvents] = useState([]);
  const [payload, setPayload] = useState("hello API Shield");
  const [endpoint, setEndpoint] = useState("/api/demo");
  const [inspection, setInspection] = useState(null);
  const [keyName, setKeyName] = useState("");
  const [keys, setKeys] = useState([]);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState("overview");
  const [installPrompt, setInstallPrompt] = useState(null);
  const [installMessage, setInstallMessage] = useState("");

  useEffect(() => {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(error => console.error("Service worker registration failed:", error));
    }
    function handleInstallPrompt(event) {
      event.preventDefault();
      setInstallPrompt(event);
    }
    function handleInstalled() {
      setInstallPrompt(null);
      setInstallMessage("API Shield was installed.");
    }
    window.addEventListener("beforeinstallprompt", handleInstallPrompt);
    window.addEventListener("appinstalled", handleInstalled);
    return () => {
      window.removeEventListener("beforeinstallprompt", handleInstallPrompt);
      window.removeEventListener("appinstalled", handleInstalled);
    };
  }, []);

  async function request(path, options = {}) {
    const response = await fetch(`${api.replace(/\/$/, "")}${path}`, { ...options, headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(options.headers || {}) } });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.message || `Request failed (${response.status})`);
    return body;
  }
  async function login(e) {
    e.preventDefault(); setBusy(true); setError("");
    try { const result = await request("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password, deviceId }) }); setToken(result.token); localStorage.setItem("apiShieldToken", result.token); localStorage.setItem("apiShieldApi", api); }
    catch (err) { setError(err.message); } finally { setBusy(false); }
  }
  async function refresh() {
    if (!token) return;
    setBusy(true);
    try { const [overview, feed, keyData] = await Promise.all([request("/api/dashboard/overview"), request("/api/events"), request("/api/keys")]); setData(overview); setEvents(feed.events); setKeys(keyData.keys); setError(""); }
    catch (err) { setError(err.message); if (err.message.toLowerCase().includes("session")) logout(); }
    finally { setBusy(false); }
  }
  function logout() { setToken(""); setData(null); localStorage.removeItem("apiShieldToken"); }
  useEffect(() => { if (token) refresh(); }, [token]);
  useEffect(() => { if (!token) return; const id = setInterval(refresh, 10000); return () => clearInterval(id); }, [token, api]);
  async function inspect(e) { e.preventDefault(); try { setInspection(await request("/api/inspect", { method: "POST", body: JSON.stringify({ endpoint, payload }) })); await refresh(); } catch (err) { setError(err.message); } }
  async function createKey(e) { e.preventDefault(); try { await request("/api/keys", { method: "POST", body: JSON.stringify({ name: keyName }) }); setKeyName(""); await refresh(); } catch (err) { setError(err.message); } }
  async function installWindowsApp() {
    if (!installPrompt) {
      setInstallMessage("In Microsoft Edge or Chrome, open the browser menu and choose Install API Shield.");
      return;
    }
    await installPrompt.prompt();
    const choice = await installPrompt.userChoice;
    setInstallMessage(choice.outcome === "accepted" ? "Installing API Shield…" : "");
    setInstallPrompt(null);
  }

  if (!token) return <main className="login-wrap"><div className="login-card"><div className="brand"><div className="brand-icon"><Shield/></div><div><b>API SHIELD</b><small>SECURITY COMMAND CENTER</small></div></div><h1>Secure your APIs.<br/><span>Stay in control.</span></h1><p className="muted">Sign in to monitor threats, inspect requests and manage your API security.</p><form onSubmit={login} className="login-form"><label>Backend API URL<input value={api} onChange={e=>setApi(e.target.value)} /></label><label>Email<input type="email" value={email} onChange={e=>setEmail(e.target.value)} required/></label><label>Password<input type="password" value={password} onChange={e=>setPassword(e.target.value)} required/></label>{error && <p className="error">{error}</p>}<button disabled={busy}>{busy?"Signing in…":"Sign in to console"}</button></form><div className="app-downloads"><a className="apk-download" href="https://github.com/manjum43647-hub/api-shield-1/releases/download/android-latest/API-Shield.apk"><Download size={15}/> Download Android APK</a><button className="windows-install" onClick={installWindowsApp}><Download size={15}/> Install on Windows</button></div>{installMessage&&<p className="install-message">{installMessage}</p>}<p className="hint">Local demo: admin@apishield.dev / Shield@123</p></div></main>;

  const m = data?.metrics || {};
  return <div className="app-shell"><aside className="sidebar"><div className="brand"><div className="brand-icon"><Shield/></div><div><b>API SHIELD</b><small>SECURITY CONSOLE</small></div></div><div className="workspace"><span className="dot"/> SYSTEM ONLINE</div><nav>{[["overview","Overview",Activity],["inspect","Request inspector",Zap],["keys","API keys",KeyRound],["events","Security events",AlertTriangle]].map(([id,label,Icon])=><button key={id} className={tab===id?"nav active":"nav"} onClick={()=>setTab(id)}><Icon size={17}/>{label}</button>)}</nav><div className="side-bottom"><span className="avatar">AD</span><div><b>Administrator</b><small>{email}</small></div><button className="icon-btn" onClick={logout} title="Sign out"><LogOut size={17}/></button></div></aside><main className="main"><header><div><p className="eyebrow">API SECURITY / LIVE MONITORING</p><h2>{tab==="overview"?"Overview":tab==="inspect"?"Request inspector":tab==="keys"?"API key management":"Security events"}</h2></div><div className="header-actions"><span className="live"><i/> LIVE</span><details className="install-menu"><summary><Download size={15}/> Get the app</summary><div className="install-options"><a href="https://github.com/manjum43647-hub/api-shield-1/releases/download/android-latest/API-Shield.apk"><Download size={14}/> Android APK</a><button onClick={installWindowsApp}><Download size={14}/> Install on Windows</button></div></details><button className="secondary" onClick={refresh} disabled={busy}><RefreshCw size={15}/> Refresh</button></div></header>{installMessage&&<p className="install-message">{installMessage}</p>}{error&&<div className="error-banner">{error}</div>}
  {tab==="overview"&&<><section className="welcome"><div><span className="pill">PROTECTION ACTIVE</span><h3>Your API perimeter is being monitored.</h3><p>Threat detection and request monitoring are running.</p></div><ShieldCheck size={54}/></section><section className="metrics"><Metric icon={Activity} label="Total requests" value={m.totalRequests??"—"} tone="blue"/><Metric icon={Ban} label="Blocked requests" value={m.blockedRequests??"—"} tone="red"/><Metric icon={AlertTriangle} label="Active alerts" value={m.alerts??"—"} tone="amber"/><Metric icon={ShieldCheck} label="Protection rate" value={`${m.protectionRate??0}%`} tone="green"/></section><section className="panels"><div className="panel"><div className="panel-head"><h3>Protection layers</h3><span className="small-green">ALL SYSTEMS ACTIVE</span></div>{(data?.protection||[]).map(x=><div className="layer" key={x.name}><span><CheckCircle2 size={17}/>{x.name}</span><b>{x.status}</b></div>)}</div><div className="panel"><div className="panel-head"><h3>Recent security events</h3><button className="text-btn" onClick={()=>setTab("events")}>View all</button></div><EventList events={events.slice(0,4)}/></div></section></>}
  {tab==="events"&&<section className="panel"><div className="panel-head"><h3>Security event feed</h3><span className="muted">{events.length} recent events</span></div><EventList events={events}/></section>}
  {tab==="inspect"&&<section className="panel inspector"><h3>Test a request payload</h3><p className="muted">Run the sample payload through API Shield's demonstration detection rules.</p><form onSubmit={inspect}><label>Endpoint<input value={endpoint} onChange={e=>setEndpoint(e.target.value)}/></label><label>Request payload<textarea value={payload} onChange={e=>setPayload(e.target.value)} rows="5"/></label><button><Play size={16}/> Inspect request</button></form>{inspection&&<div className={inspection.allowed?"result allowed":"result blocked"}>{inspection.allowed?<CheckCircle2/>:<XCircle/>}<div><b>{inspection.decision}</b><p>{inspection.reason}</p></div></div>}</section>}
  {tab==="keys"&&<section className="panel"><h3>API keys</h3><form className="key-form" onSubmit={createKey}><input placeholder="Application name" value={keyName} onChange={e=>setKeyName(e.target.value)} required/><button>Create demo key</button></form>{keys.map(k=><div className="key-row" key={k.id}><KeyRound/><div><b>{k.name}</b><small>{k.prefix}•••••••• · {new Date(k.createdAt).toLocaleString()}</small></div><span className="small-green">ACTIVE</span></div>)}</section>}
  <footer>API SHIELD <span>·</span> Educational security monitoring starter <span>·</span> Auto-refresh every 10 seconds</footer></main></div>;
}
function Metric({icon:Icon,label,value,tone}){return <div className="metric"><div className={`metric-icon ${tone}`}><Icon size={19}/></div><div><small>{label}</small><strong>{value}</strong></div></div>}
function EventList({events}){return events.length?events.map(e=><div className="event" key={e.id}><span className={`severity ${e.severity.toLowerCase()}`}>{e.severity}</span><div className="event-info"><b>{e.type}</b><small>{e.endpoint} · {e.source}</small></div><span className={e.status==="BLOCKED"?"status blocked":"status"}>{e.status}</span><time>{new Date(e.time).toLocaleTimeString()}</time></div>):<p className="muted">No events recorded yet.</p>}
createRoot(document.getElementById("root")).render(<App/>);
