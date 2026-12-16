# Sentinel Backend

Express + Socket.IO + MQTT bridge for the Sentinel Secure Smart Lock dashboard.

## Run locally

Requires Node.js 20 or newer.

```bash
npm install
npm start
```

The service listens on port 3001 by default (or the `PORT` environment variable).

## Endpoints

- `GET /health` — service and MQTT status
- `GET /api/state` — latest lock and MQTT state
- `GET /api/events?limit=100` — recent access events
- `GET /api/analytics` — event analytics
- `POST /api/acknowledge` — acknowledge current alert
- `POST /api/demo/event` — create a simulated dashboard event

Socket.IO emits `snapshot` and `new-event`, and sends a `bootstrap` packet to new clients.

## Environment variables

- `PORT` (default: `3001`)
- `MQTT_URL` (default: `mqtt://broker.hivemq.com:1883`)
- `EVENT_TOPIC` (default: `securelock/events`)
- `STATUS_TOPIC` (default: `securelock/status`)
- `AES_KEY` (demo default is embedded in the firmware and backend)

The defaults match the current Wokwi demo firmware. The public MQTT broker and demo AES key are for classroom demonstration only, not production security. Use a private broker, a unique key stored as a deployment secret, and authenticated dashboard endpoints before real-world use.

Deploy this directory as a Node web service with build command `npm install` and start command `npm start`.
