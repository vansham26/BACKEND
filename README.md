# Sentinel Backend

Express + Socket.IO + MQTT bridge for the Sentinel Secure Smart Lock dashboard.

## Run locally

Requires Node.js 20 or newer.

```bash
npm install
npm start
```

The service listens on port 3001 by default, or the `PORT` environment variable.

## Endpoints

- `GET /health` — service and MQTT status
- `GET /api/state` — latest lock and MQTT state
- `GET /api/events?limit=100` — recent access events
- `GET /api/analytics` — event analytics
- `POST /api/acknowledge` — acknowledge current alert
- `POST /api/demo/event` — create a simulated dashboard event

Socket.IO emits `snapshot` and `new-event`, and sends a `bootstrap` packet to new authenticated clients.

## Environment variables

- `PORT` (default: `3001`)
- `MQTT_URL` (default: `mqtt://broker.hivemq.com:1883`)
- `EVENT_TOPIC` (default: `securelock/events`)
- `STATUS_TOPIC` (default: `securelock/status`)
- `AES_KEY` (demo default is embedded in the firmware and backend)
- `DASHBOARD_URL` (default: current Sentinel Vercel dashboard)
- `BASIC_AUTH_USER` and `BASIC_AUTH_PASS` (set both to protect the dashboard, API and Socket.IO)

## Free demo access from outside your PC

This backend can proxy the existing Vercel dashboard from the same origin, so the dashboard's relative API and Socket.IO connections reach this service.

For a temporary free demo tunnel, run the backend on your PC and expose port 3001 with a free tunnel utility such as LocalTunnel. The PC and both processes must remain running. The public tunnel address is temporary and can change when it reconnects. This is a demo arrangement, not always-on hosting.

Example PowerShell:

```powershell
$env:PORT = "3001"
$env:BASIC_AUTH_USER = "choose-a-username"
$env:BASIC_AUTH_PASS = "choose-a-strong-password"
npm start
```

In a second terminal:

```powershell
npx --yes localtunnel --port 3001
```

Open the tunnel URL and enter the same username/password when prompted.

The public MQTT broker and demo AES key are for classroom demonstration only, not production security. Use a private broker, a unique key stored as a deployment secret, and authenticated dashboard endpoints before real-world use. The local `events.json` file is not durable cloud storage.
