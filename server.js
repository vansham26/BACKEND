import express from "express";
import cors from "cors";
import mqtt from "mqtt";
import { Server } from "socket.io";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

app.use(cors());
app.use(express.json({ limit: "32kb" }));

const PORT = Number(process.env.PORT || 3001);
const MQTT_URL = process.env.MQTT_URL || "mqtt://broker.hivemq.com:1883";
const EVENT_TOPIC = process.env.EVENT_TOPIC || "securelock/events";
const STATUS_TOPIC = process.env.STATUS_TOPIC || "securelock/status";
const AES_KEY = process.env.AES_KEY || "214567891032547698BADCFE11223344";
const DASHBOARD_URL = process.env.DASHBOARD_URL || "https://dashboard-n36yinbnb-vansham.vercel.app";
const BASIC_AUTH_USER = process.env.BASIC_AUTH_USER || "";
const BASIC_AUTH_PASS = process.env.BASIC_AUTH_PASS || "";
const historyPath = path.join(process.cwd(), "events.json");

if (BASIC_AUTH_USER && BASIC_AUTH_PASS) {
  app.use((req, res, next) => {
    const header = req.headers.authorization || "";
    const [scheme, token] = header.split(" ");
    let supplied = "";
    try { supplied = Buffer.from(token || "", "base64").toString("utf8"); } catch {}
    const expected = BASIC_AUTH_USER + ":" + BASIC_AUTH_PASS;
    const a = Buffer.from(supplied);
    const b = Buffer.from(expected);
    const valid = scheme === "Basic" && a.length === b.length && crypto.timingSafeEqual(a, b);
    if (!valid) {
      res.setHeader("WWW-Authenticate", 'Basic realm="Sentinel Secure Dashboard"');
      return res.status(401).send("Authentication required");
    }
    next();
  });
}

if (BASIC_AUTH_USER && BASIC_AUTH_PASS) {
  io.use((socket, next) => {
    const header = socket.handshake.headers.authorization || "";
    const [scheme, token] = header.split(" ");
    let supplied = "";
    try { supplied = Buffer.from(token || "", "base64").toString("utf8"); } catch {}
    const expected = BASIC_AUTH_USER + ":" + BASIC_AUTH_PASS;
    const a = Buffer.from(supplied);
    const b = Buffer.from(expected);
    const valid = scheme === "Basic" && a.length === b.length && crypto.timingSafeEqual(a, b);
    if (!valid) return next(new Error("Authentication required"));
    next();
  });
}

let events = [];
try { events = JSON.parse(fs.readFileSync(historyPath, "utf8")); } catch {}

let device = {
  online: false, granted: 0, denied: 0, failed: 0, alarm: false,
  lockout: false, door: "LOCKED", unlockRemainingMs: 0,
  lockoutRemainingMs: 0, lastSeenAt: null, acknowledged: false
};

const realAccessEvents = events.filter(e => !e.simulated && ["ACCESS", "RFID"].includes(e.type));
device.granted = realAccessEvents.filter(e => e.type === "ACCESS" && e.result === "GRANTED").length;
device.denied = realAccessEvents.filter(e => e.result === "DENIED").length;
for (const event of realAccessEvents.slice().reverse()) {
  if (event.result === "GRANTED") device.failed = 0;
  else if (event.result === "DENIED") device.failed += 1;
}

let mqttState = { connected: false, error: null, broker: MQTT_URL };

const analytics = () => {
  const real = events.filter(e => !e.simulated);
  const granted = real.filter(e => e.result === "GRANTED").length;
  const denied = real.filter(e => e.result === "DENIED").length;
  const roles = ["ADMIN", "STAFF", "GUEST"].map(name => ({
    name, value: real.filter(e => e.role === name && e.result === "GRANTED").length
  }));
  const timeline = Array.from({ length: 7 }, (_, i) => {
    const d = new Date();
    d.setDate(d.getDate() - (6 - i));
    const day = d.toLocaleDateString("en-US", { weekday: "short" });
    const dayEvents = real.filter(e => new Date(e.timestamp).toDateString() === d.toDateString());
    return {
      day,
      granted: dayEvents.filter(e => e.result === "GRANTED").length,
      denied: dayEvents.filter(e => e.result === "DENIED").length
    };
  });
  const total = granted + denied;
  return { timeline, roles, total, granted, denied, successRate: total ? Math.round(granted / total * 100) : 0 };
};

const snapshot = () => ({ device: { ...device }, mqtt: { ...mqttState } });
function persist() {
  try { fs.writeFileSync(historyPath, JSON.stringify(events.slice(0, 500), null, 2)); } catch {}
}
function emitSnapshot() { io.emit("snapshot", snapshot()); }
function addEvent(event) {
  const item = { id: crypto.randomUUID(), timestamp: new Date().toISOString(), ...event };
  if (!item.simulated) {
    if (item.type === "ACCESS" && item.result === "GRANTED") {
      device.granted += 1;
      device.failed = 0;
    } else if (["ACCESS", "RFID"].includes(item.type) && item.result === "DENIED") {
      device.denied += 1;
      device.failed += 1;
    } else if (item.type === "LOCKOUT" && item.result === "CLEARED") {
      device.failed = 0;
    }
  }
  events.unshift(item);
  events = events.slice(0, 500);
  persist();
  io.emit("new-event", item);
  emitSnapshot();
}
function decryptEvent(hex) {
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 32 !== 0) throw Error("Invalid encrypted event");
  const decipher = crypto.createDecipheriv("aes-128-ecb", Buffer.from(AES_KEY, "hex"), null);
  decipher.setAutoPadding(true);
  return Buffer.concat([decipher.update(Buffer.from(hex, "hex")), decipher.final()]).toString("utf8");
}
function parsePlainEvent(plain) {
  const fields = Object.fromEntries(plain.split(";").map(part => {
    const i = part.indexOf("=");
    return i < 0 ? [part, ""] : [part.slice(0, i), part.slice(i + 1)];
  }));
  return {
    type: fields.type || "UNKNOWN", uid: fields.uid || "", role: fields.role || "NONE",
    result: fields.result || "UNKNOWN", reason: fields.reason || "", source: "Wokwi-ESP32"
  };
}
function markHeartbeat() {
  device.online = true;
  device.lastSeenAt = new Date().toISOString();
}

const client = mqtt.connect(MQTT_URL, {
  clientId: "sentinel-backend-" + crypto.randomBytes(5).toString("hex"),
  reconnectPeriod: 3000, connectTimeout: 10000, clean: true
});
client.on("connect", () => {
  mqttState = { connected: true, error: null, broker: MQTT_URL };
  client.subscribe([EVENT_TOPIC, STATUS_TOPIC], err => {
    if (err) mqttState.error = err.message;
    emitSnapshot();
  });
});
client.on("reconnect", () => { mqttState.connected = false; emitSnapshot(); });
client.on("close", () => { mqttState.connected = false; emitSnapshot(); });
client.on("error", err => {
  mqttState.connected = false;
  mqttState.error = err.message;
  emitSnapshot();
});
client.on("message", (topic, payload) => {
  const raw = payload.toString();
  if (topic === EVENT_TOPIC) {
    try {
      const packet = JSON.parse(raw);
      if (packet.algorithm !== "AES-128-ECB" || !packet.encrypted) return;
      const parsed = parsePlainEvent(decryptEvent(packet.encrypted));
      markHeartbeat();
      addEvent(parsed);
    } catch (err) {
      mqttState.error = "Event decode failed: " + err.message;
      emitSnapshot();
    }
  }
  if (topic === STATUS_TOPIC) {
    try {
      const status = JSON.parse(raw);
      markHeartbeat();
      if (Number.isFinite(Number(status.granted))) device.granted = Number(status.granted);
      if (Number.isFinite(Number(status.denied))) device.denied = Number(status.denied);
      if (Number.isFinite(Number(status.failed))) device.failed = Number(status.failed);
      device.alarm = Boolean(Number(status.alarm));
      device.lockout = Boolean(Number(status.lockout));
      device.door = "LOCKED";
      emitSnapshot();
    } catch {}
  }
});

app.get("/health", (_q, res) => res.json({ ok: true, mqtt: mqttState.connected }));
app.get("/api/state", (_q, res) => res.json(snapshot()));
app.get("/api/events", (q, res) => res.json(events.slice(0, Math.min(500, Math.max(1, Number(q.query.limit) || 100)))));
app.get("/api/analytics", (_q, res) => res.json(analytics()));
app.post("/api/acknowledge", (_q, res) => {
  device.acknowledged = true;
  emitSnapshot();
  res.json({ ok: true });
});
app.post("/api/demo/event", (q, res) => {
  const { type = "ACCESS", result = "GRANTED", role = "ADMIN" } = q.body || {};
  if (!["ACCESS", "INTRUSION", "LOCKOUT", "RFID"].includes(type) ||
      !["GRANTED", "DENIED", "WARNING"].includes(result) ||
      !["ADMIN", "STAFF", "GUEST"].includes(role)) {
    return res.status(400).json({ error: "Invalid demo event" });
  }
  addEvent({
    type, result, role, uid: "SIMULATED",
    reason: "Dashboard demo event", source: "Sentinel demo", simulated: true
  });
  res.json({ ok: true });
});

// Serve the already-deployed dashboard through this same origin. Its relative
// /api/* and /socket.io/* requests then reach this backend without frontend edits.
app.use(async (req, res, next) => {
  if (req.path.startsWith("/api/") || req.path.startsWith("/socket.io")) return next();
  if (req.method !== "GET" && req.method !== "HEAD") return next();
  try {
    const target = new URL(req.originalUrl, DASHBOARD_URL);
    const upstream = await fetch(target, {
      method: req.method,
      headers: {
        accept: req.headers.accept || "*/*",
        "user-agent": req.headers["user-agent"] || "Sentinel-Dashboard-Proxy"
      }
    });
    res.status(upstream.status);
    for (const name of ["content-type", "cache-control", "etag", "last-modified", "expires", "vary", "location"]) {
      const value = upstream.headers.get(name);
      if (value) res.setHeader(name, value);
    }
    const body = req.method === "HEAD" ? null : Buffer.from(await upstream.arrayBuffer());
    res.end(body);
  } catch (error) {
    res.status(502).type("text/plain").send("Sentinel dashboard proxy failed: " + error.message);
  }
});

io.on("connection", socket => socket.emit("bootstrap", {
  snapshot: snapshot(), events: events.slice(0, 100), analytics: analytics()
}));

server.listen(PORT, "0.0.0.0", () => console.log("Sentinel backend listening on " + PORT));
