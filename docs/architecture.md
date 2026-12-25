# Architecture

```
log files -> agent/collectors -> agent/parsers -> event bus -+-> ml/pipeline (rules, models) -> alerts
                                                            +-> persister -> SQLite (FTS5)
                                                            +-> WebSocket and SSE clients
REST API (api/) reads SQLite. The React dashboard (frontend/) uses the API and the WebSocket.
```

- The tailer reads whole new lines from each source and hands them to the parser chosen by file name.
- The event bus gives every subscriber its own bounded queue. A slow one loses its oldest events and does not block the others.
- The detection pipeline and the persister are both subscribers, so detection does not wait on storage.
- The rule engine keeps sliding windows in the log's own time (`ml/rules/`). The models are in `ml/models/`.
- Authentication is off until a JWT secret is set. Rate limiting is per IP.

The detection list and API reference are in the [README](../README.md).
