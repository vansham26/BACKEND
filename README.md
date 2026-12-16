# Sentinel Secure Smart Lock — Backend

Express, Socket.IO, and MQTT bridge for the ESP32 Sentinel dashboard.

## Run on Windows (free)

Requires Node.js 20 or newer.

1. Open PowerShell.
2. Run:

```powershell
cd "$env:USERPROFILE\Documents\Secure_Smart_Lock\SentinelBackend"
.\run-free.ps1
```

The script starts the backend and the LocalTunnel supervisor in the background. The current public URL is written to `active-url.txt`. Detailed logs are in `backend.log`, `backend-error.log`, `tunnel.log`, and `supervisor.log`.

A Windows Startup shortcut is installed so the supervisor starts again at the next Windows sign-in. Keep the PC awake and connected to the internet while the dashboard needs to be live.

## Dashboard and API

The backend serves the existing Vercel dashboard through the same origin and handles its relative API/Socket.IO requests.

- `GET /health` — backend, MQTT, and device heartbeat status
- `GET /api/state` — device and MQTT state
- `GET /api/events?limit=100` — recent events
- `GET /api/analytics` — access analytics
- `POST /api/acknowledge` — acknowledge the current alert
- `POST /api/demo/event` — create a clearly labelled simulated event
- Socket.IO — `bootstrap`, `snapshot`, and `new-event`

The ESP32 publishes encrypted access events to `securelock/events` and JSON status heartbeats to `securelock/status`. The expected status interval is five seconds. The backend considers the device offline after 35 seconds without a valid heartbeat.

## Environment variables

- `PORT` (default 3001; Windows supervisor uses 3002)
- `MQTT_URL` (default `mqtt://broker.hivemq.com:1883`)
- `EVENT_TOPIC` (default `securelock/events`)
- `STATUS_TOPIC` (default `securelock/status`)
- `AES_KEY` (demo default matches the Wokwi firmware)
- `HEARTBEAT_TIMEOUT_MS` (default 35000)

## Validation

Run `node smoke-test.mjs` to exercise MQTT heartbeats, AES event decryption, access counters, lockout, intrusion/alert clearing, device timeout, and Socket.IO polling.

## Important limitations

This is a free classroom/demo setup, not always-on cloud hosting. The PC must remain powered on and online. The free LocalTunnel URL may occasionally change if its tunnel process is restarted; the current address is recorded in `active-url.txt`.

The public HiveMQ broker, shared demo AES key, AES-ECB encryption, and unauthenticated demo dashboard are not appropriate for real door security. Use a private authenticated broker, stronger authenticated encryption, protected dashboard/API access, and durable storage before any real-world deployment.
