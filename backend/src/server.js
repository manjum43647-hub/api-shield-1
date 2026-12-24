import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import crypto from "node:crypto";

dotenv.config();
const app = express();
const PORT = Number(process.env.PORT || 5000);
const HOST = process.env.HOST || "0.0.0.0";
const SECRET = process.env.JWT_SECRET || "development-only-change-me";
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "admin@apishield.dev";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "Shield@123";
const DEVICE_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const corsOrigins = process.env.CORS_ORIGIN?.split(",").map(origin => {
  const value = origin.trim();
  return /^https?:\/\//i.test(value) ? value : `https://${value}`;
});

app.use(helmet());
app.use(cors({ origin: corsOrigins || true }));
app.use(express.json({ limit: "64kb" }));
app.use("/api", rateLimit({ windowMs: 60_000, limit: 180, standardHeaders: true, legacyHeaders: false }));

const deviceStates = new Map();
const consolePolicies = [
  { id: "policy-products", name: "Products API", endpoint: "/api/products", limit: 5, window: 60, algorithm: "fixed_window", active: true },
  { id: "policy-users", name: "Users API", endpoint: "/api/users", limit: 10, window: 60, algorithm: "sliding_window", active: true },
  { id: "policy-login", name: "Login API", endpoint: "/api/login", limit: 3, window: 60, algorithm: "fixed_window", active: true }
];
let consoleLogs = [];
const consoleBlocks = new Map();
const consoleWindows = new Map();

function consoleDashboard() {
  return {
    policies: consolePolicies,
    logs: consoleLogs,
    limiterState: { blocks: Object.fromEntries(consoleBlocks) },
    health: { status: "ok", storage: "in-memory", redis: { connected: false } }
  };
}

function createDeviceState() {
  return { totalRequests: 0, blockedRequests: 0, alerts: 0, events: [], keys: [] };
}
function stateFor(deviceId) {
  if (!deviceStates.has(deviceId)) deviceStates.set(deviceId, createDeviceState());
  return deviceStates.get(deviceId);
}

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ message: "Authentication required" });
  try {
    const user = jwt.verify(token, SECRET);
    if (typeof user !== "object" || typeof user.deviceId !== "string" || !DEVICE_ID_PATTERN.test(user.deviceId)) throw new Error("Invalid device session");
    req.user = user;
    next();
  }
  catch { return res.status(401).json({ message: "Session expired. Please sign in again." }); }
}
function addEvent(state, severity, type, endpoint, status, source = "device") {
  state.events.unshift({ id: crypto.randomUUID(), time: new Date().toISOString(), severity, type, endpoint, status, source });
  state.events = state.events.slice(0, 50);
  if (status === "BLOCKED") state.blockedRequests++;
  if (severity === "HIGH") state.alerts++;
}

app.get("/api/health", (_req, res) => res.json({ status: "ok", service: "API Shield", timestamp: new Date().toISOString() }));
app.get("/api/dashboard", (_req, res) => res.json(consoleDashboard()));
app.post("/api/test", (req, res) => {
  const input = req.body || {};
  const endpoint = typeof input.endpoint === "string" ? input.endpoint : "/api/products";
  const method = typeof input.method === "string" ? input.method : "GET";
  const apiKey = typeof input.apiKey === "string" && input.apiKey ? input.apiKey : "anonymous";
  const ipAddress = typeof input.ipAddress === "string" && input.ipAddress ? input.ipAddress : "127.0.0.1";
  const clientId = `${ipAddress}:${apiKey}`;
  const client = apiKey === "anonymous" ? ipAddress : apiKey;
  const policy = consolePolicies.find(item => item.active && item.endpoint === endpoint);
  const now = Date.now();
  const blockUntil = consoleBlocks.get(clientId) || 0;
  let blocked = blockUntil > now;
  let limit = policy?.limit ?? null;
  let remaining = limit;
  let reason = policy ? "Policy check passed" : "No matching policy";

  if (policy && !blocked) {
    const windowKey = `${clientId}:${policy.id}`;
    const windowState = consoleWindows.get(windowKey) || { count: 0, expiresAt: now + policy.window * 1000 };
    if (windowState.expiresAt <= now) {
      windowState.count = 0;
      windowState.expiresAt = now + policy.window * 1000;
    }
    windowState.count++;
    consoleWindows.set(windowKey, windowState);
    remaining = Math.max(0, policy.limit - windowState.count);
    if (windowState.count > policy.limit) {
      blocked = true;
      consoleBlocks.set(clientId, now + policy.window * 1000);
      remaining = 0;
      reason = `Rate limit exceeded: ${policy.limit} requests per ${policy.window}s`;
    }
  }

  const log = {
    timestamp: now,
    endpoint,
    method,
    client,
    clientId,
    status: blocked ? 429 : 200,
    decision: blocked ? "Blocked" : "Allowed",
    reason,
    latency: `${18 + Math.floor(Math.random() * 35)} ms`,
    remaining,
    limit
  };
  consoleLogs.unshift(log);
  consoleLogs = consoleLogs.slice(0, 500);
  res.json({ log });
});
app.post("/api/policies", (req, res) => {
  const body = req.body || {};
  const name = String(body.name || "").trim();
  const endpoint = String(body.endpoint || "").trim();
  const limit = Number(body.limit);
  const window = Number(body.window);
  if (!name || !endpoint.startsWith("/") || !Number.isInteger(limit) || limit <= 0 || !Number.isInteger(window) || window <= 0) {
    return res.status(400).json({ data: null, message: "Invalid policy" });
  }
  const policy = { id: crypto.randomUUID(), name, endpoint, limit, window, algorithm: body.algorithm === "sliding_window" ? "sliding_window" : "fixed_window", active: body.active !== false };
  consolePolicies.push(policy);
  res.status(201).json({ policy });
});
app.put("/api/policies/:name", (req, res) => {
  const policy = consolePolicies.find(item => item.name === req.params.name);
  if (!policy) return res.status(404).json({ data: null, message: "Policy not found" });
  const body = req.body || {};
  policy.name = String(body.name || policy.name).trim();
  policy.endpoint = String(body.endpoint || policy.endpoint).trim();
  policy.limit = Number(body.limit) || policy.limit;
  policy.window = Number(body.window) || policy.window;
  policy.algorithm = body.algorithm === "sliding_window" ? "sliding_window" : "fixed_window";
  policy.active = body.active !== false;
  res.json({ policy });
});
app.post("/api/policies/:name/:action", (req, res) => {
  const policy = consolePolicies.find(item => item.name === req.params.name);
  if (!policy) return res.status(404).json({ data: null, message: "Policy not found" });
  if (req.params.action !== "activate" && req.params.action !== "deactivate") return res.status(400).json({ data: null, message: "Invalid policy action" });
  policy.active = req.params.action === "activate";
  res.json({ policy });
});
app.post("/api/reset", (_req, res) => {
  consolePolicies.splice(0, consolePolicies.length,
    { id: "policy-products", name: "Products API", endpoint: "/api/products", limit: 5, window: 60, algorithm: "fixed_window", active: true },
    { id: "policy-users", name: "Users API", endpoint: "/api/users", limit: 10, window: 60, algorithm: "sliding_window", active: true },
    { id: "policy-login", name: "Login API", endpoint: "/api/login", limit: 3, window: 60, algorithm: "fixed_window", active: true }
  );
  consoleLogs = [];
  consoleBlocks.clear();
  consoleWindows.clear();
  res.json({ reset: true });
});
app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body || {};
  const deviceId = req.body?.deviceId ?? crypto.randomUUID();
  if (typeof deviceId !== "string" || !DEVICE_ID_PATTERN.test(deviceId)) return res.status(400).json({ message: "Invalid device ID" });
  if (email !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) return res.status(401).json({ message: "Invalid email or password" });
  const token = jwt.sign({ email, role: "admin", deviceId }, SECRET, { expiresIn: "8h" });
  res.json({ token, user: { email, role: "admin" } });
});
app.get("/api/dashboard/overview", auth, (req, res) => {
  const state = stateFor(req.user.deviceId);
  res.json({
    metrics: { totalRequests: state.totalRequests, blockedRequests: state.blockedRequests, alerts: state.alerts, protectionRate: state.totalRequests ? Number((state.blockedRequests / state.totalRequests * 100).toFixed(1)) : 0 },
    protection: [{ name: "Rate limiting", status: "ACTIVE" }, { name: "Threat inspection", status: "ACTIVE" }, { name: "JWT validation", status: "ACTIVE" }, { name: "Security headers", status: "ACTIVE" }],
    updatedAt: new Date().toISOString()
  });
});
app.get("/api/events", auth, (req, res) => {
  const state = stateFor(req.user.deviceId);
  res.json({ events: state.events.slice(0, Math.min(Number(req.query.limit) || 20, 50)) });
});
app.post("/api/inspect", auth, (req, res) => {
  const { endpoint = "/demo", payload = "" } = req.body || {};
  if (typeof endpoint !== "string" || typeof payload !== "string" || endpoint.length > 300 || payload.length > 5000) return res.status(400).json({ message: "Invalid input" });
  const state = stateFor(req.user.deviceId);
  state.totalRequests++;
  const checks = [
    { name: "SQL injection", regex: /(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*--)/i },
    { name: "Cross-site scripting", regex: /<script\b|javascript:/i },
    { name: "Path traversal", regex: /\.\.[/\\]/ },
    { name: "Command injection", regex: /(;|\|\|)\s*(cat|curl|wget|bash|sh)\b/i }
  ];
  const match = checks.find(rule => rule.regex.test(payload));
  if (match) {
    addEvent(state, "HIGH", `${match.name} pattern detected`, endpoint, "BLOCKED");
    return res.json({ allowed: false, decision: "BLOCKED", reason: `${match.name} pattern detected`, checkedAt: new Date().toISOString() });
  }
  addEvent(state, "LOW", "Request passed demo inspection", endpoint, "ALLOWED");
  res.json({ allowed: true, decision: "ALLOWED", reason: "No demo rule matched", checkedAt: new Date().toISOString() });
});
app.get("/api/keys", auth, (req, res) => res.json({ keys: stateFor(req.user.deviceId).keys }));
app.post("/api/keys", auth, (req, res) => {
  const name = String(req.body?.name || "").trim().slice(0, 60);
  if (!name) return res.status(400).json({ message: "Key name is required" });
  const state = stateFor(req.user.deviceId);
  const key = { id: crypto.randomUUID(), name, prefix: `ash_test_${crypto.randomBytes(4).toString("hex")}`, createdAt: new Date().toISOString(), active: true };
  state.keys.unshift(key);
  res.status(201).json({ key });
});
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ message: "Internal server error" });
});
app.listen(PORT, HOST, () => console.log(`API Shield API listening on http://${HOST}:${PORT}`));
