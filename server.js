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
const HEARTBEAT_TIMEOUT_MS = Math.max(10000, Number(process.env.HEARTBEAT_TIMEOUT_MS || 35000));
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

// Restore the dashboard summary counters from persisted real device events.
// This prevents valid event history being hidden by zero-valued defaults.
const realAccessEvents = events.filter(e => !e.simulated && ["ACCESS", "RFID"].includes(e.type));
device.granted = realAccessEvents.filter(e => e.type === "ACCESS" && e.result === "GRANTED").length;
device.denied = realAccessEvents.filter(e => e.result === "DENIED").length;
for (const event of events.slice().reverse()) {
  if (event.simulated) continue;
  if ((event.type === "ACCESS" && event.result === "GRANTED") ||
      (event.type === "ALARM_CLEAR" && event.result === "GRANTED")) device.failed = 0;
  else if (["ACCESS", "RFID"].includes(event.type) && event.result === "DENIED") device.failed += 1;
}

let mqttState = { connected: false, error: null, broker: MQTT_URL };

const analytics = () => {
  const attempts = events.filter(e => !e.simulated && ["ACCESS", "RFID"].includes(e.type));
  const granted = attempts.filter(e => e.type === "ACCESS" && e.result === "GRANTED").length;
  const denied = attempts.filter(e => e.result === "DENIED").length;
  const roles = ["ADMIN", "STAFF", "GUEST"].map(name => ({
    name, value: attempts.filter(e => e.role === name && e.result === "GRANTED").length
  }));
  const timeline = Array.from({ length: 7 }, (_, i) => {
    const d = new Date();
    d.setDate(d.getDate() - (6 - i));
    const day = d.toLocaleDateString("en-US", { weekday: "short" });
    const dayEvents = attempts.filter(e => new Date(e.timestamp).toDateString() === d.toDateString());
    return {
      day,
      granted: dayEvents.filter(e => e.type === "ACCESS" && e.result === "GRANTED").length,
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

  // Keep summary cards in sync with the same real events shown in Live activity.
  if (!item.simulated) {
    if (item.type === "ACCESS" && item.result === "GRANTED") {
      device.granted += 1;
      device.failed = 0;
    } else if (["ACCESS", "RFID"].includes(item.type) && item.result === "DENIED") {
      device.denied += 1;
      device.failed += 1;
    } else if (item.type === "INTRUSION" && item.result === "DENIED") {
      device.alarm = true;
    } else if (item.type === "LOCKOUT" && item.result === "DENIED") {
      device.lockout = true;
    } else if (item.type === "LOCKOUT_CLEARED" || (item.type === "LOCKOUT" && item.result === "CLEARED")) {
      device.lockout = false;
    } else if (item.type === "ALARM_CLEAR" && item.result === "GRANTED") {
      device.alarm = false;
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
  const type = fields.type === "LOCKOUT" && fields.result === "CLEARED" ? "LOCKOUT_CLEARED" : (fields.type || "UNKNOWN");
  return {
    type, uid: fields.uid || "", role: fields.role || "NONE",
    result: fields.result || "UNKNOWN", reason: fields.reason || "", source: "Wokwi-ESP32"
  };
}
function markHeartbeat() {
  device.online = true;
  device.lastSeenAt = new Date().toISOString();
}

setInterval(() => {
  if (!device.online || !device.lastSeenAt) return;
  const age = Date.now() - Date.parse(device.lastSeenAt);
  if (!Number.isFinite(age) || age > HEARTBEAT_TIMEOUT_MS) {
    device.online = false;
    device.door = "LOCKED";
    device.unlockRemainingMs = 0;
    emitSnapshot();
  }
}, 5000).unref();

function asFlag(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  const normalized = String(value).toLowerCase();
  if (["true", "1", "yes", "on"].includes(normalized)) return true;
  if (["false", "0", "no", "off"].includes(normalized)) return false;
  return fallback;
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
      if (!status || typeof status !== "object" || Array.isArray(status)) return;
      const hasTelemetry = status.online === true || status.status === "online" ||
        ["granted", "denied", "failed", "alarm", "lockout", "door"].some(key => Object.prototype.hasOwnProperty.call(status, key));
      if (!hasTelemetry) return;
      if (status.online === false || status.status === "offline") {
        device.online = false;
        device.lastSeenAt = new Date().toISOString();
        emitSnapshot();
        return;
      }
      markHeartbeat();
      for (const key of ["granted", "denied", "failed", "unlockRemainingMs", "lockoutRemainingMs"]) {
        if (status[key] !== undefined && status[key] !== null && status[key] !== "" && Number.isFinite(Number(status[key]))) {
          device[key] = Number(status[key]);
        }
      }
      device.alarm = asFlag(status.alarm, device.alarm);
      device.lockout = asFlag(status.lockout, device.lockout);
      if (typeof status.door === "string" && ["LOCKED", "UNLOCKED"].includes(status.door.toUpperCase())) {
        device.door = status.door.toUpperCase();
      }
      emitSnapshot();
    } catch (err) {
      mqttState.error = "Status decode failed: " + err.message;
      emitSnapshot();
    }
  }
});

app.get("/health", (_q, res) => res.json({
  ok: true,
  mqtt: mqttState.connected,
  deviceOnline: device.online,
  lastSeenAt: device.lastSeenAt
}));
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
