# HTTP Task API

The HTTP task API runs application actions in the background and exposes their lifecycle through JSON endpoints. It is intended for local NetLab frontends and integrations, not as a public internet API.

## Base URL and access

In default browser mode, NetLab listens on:

~~~text
http://127.0.0.1:8765
~~~

Use the actual address and port for your running instance. Desktop mode can use a dynamically assigned localhost port.

The server validates the request host. In LAN mode, it also checks the configured client network.

Every POST request must include:

~~~http
X-NetLab: 1
~~~

This header is a request requirement, not an authentication credential. Keep the server local or within the explicitly configured trusted LAN. Do not expose it directly to the public internet.

## Endpoints

| Method | Path | Purpose | Success |
|---|---|---|---|
| POST | `/api/tasks` | Submit a background action | `202 Accepted` |
| GET | `/api/tasks` | List known tasks | `200 OK` |
| GET | `/api/tasks?id={task_id}` | Retrieve one task | `200 OK` |
| POST | `/api/tasks/cancel?id={task_id}` | Request task cancellation | `202 Accepted` |

## Submit a task

Send a JSON object containing an action and optional parameters and label.

~~~http
POST /api/tasks
X-NetLab: 1
Content-Type: application/json
~~~

Example body:

~~~json
{
  "action": "dns",
  "params": {
    "host": "example.com"
  },
  "label": "DNS check"
}
~~~

Example using curl:

~~~powershell
curl.exe -X POST "http://127.0.0.1:8765/api/tasks" `
  -H "X-NetLab: 1" `
  -H "Content-Type: application/json" `
  -d '{"action":"dns","params":{"host":"example.com"},"label":"DNS check"}'
~~~

A successful submission returns `202 Accepted` and a task snapshot. The generated task ID can be used to retrieve or cancel the task.

Unknown action names and invalid request fields are rejected rather than queued.

### Available action names

The current service registry supports:

- `discovery`
- `latency`
- `dns`
- `traceroute`
- `throughput`
- `internet`
- `receiver`
- `wifi`
- `snmp`
- `capture`
- `cellular`
- `coverage_sample`
- `usage`
- `doctor`

Each action has its own parameter requirements. For example, `dns` requires `params.host`; `latency` and `traceroute` also require a host. Consult `netlab/services.py` for the parameters supported by each action.

`params` must be a JSON object and defaults to an empty object when omitted. `label` is optional and must be a string.

## Task snapshots

Submission, lookup, listing, and cancellation return task snapshots.

A representative snapshot:

~~~json
{
  "task_id": "generated-task-id",
  "action": "dns",
  "label": "DNS check",
  "state": "completed",
  "created_at": "2026-12-06T12:00:00+00:00",
  "started_at": "2026-12-06T12:00:00+00:00",
  "completed_at": "2026-12-06T12:00:01+00:00",
  "progress": null,
  "message": "",
  "cancellation_requested": false,
  "result": {
    "example": "action-specific result"
  },
  "error": null
}
~~~

The timestamps are illustrative. Actual timestamps are ISO-8601 UTC values. Fields such as `started_at`, `completed_at`, `progress`, `result`, and `error` can be null depending on the task state.

| Field | Meaning |
|---|---|
| `task_id` | Unique identifier for this task |
| `action` | Registered action name |
| `label` | User-supplied label |
| `state` | Current lifecycle state |
| `created_at` | Submission timestamp |
| `started_at` | Time execution began, or null |
| `completed_at` | Terminal-state timestamp, or null |
| `progress` | Optional numeric progress from 0 to 100 |
| `message` | Optional progress or status message |
| `cancellation_requested` | Whether cancellation has been requested |
| `result` | Action result, or null |
| `error` | Failure information, or null |

### Lifecycle states

- `queued`: accepted and waiting for a worker.
- `running`: currently executing.
- `completed`: finished successfully.
- `failed`: execution raised an error.
- `cancelled`: cancellation took effect.

`completed`, `failed`, and `cancelled` are terminal states.

A failed task can include an error object:

~~~json
{
  "code": "OPERATION_FAILED",
  "message": "Description of the failure",
  "details": {
    "exception": "ExceptionType"
  }
}
~~~

Actual error messages and exception types depend on the failure.

## List tasks

~~~http
GET /api/tasks
~~~

Returns all task snapshots currently retained by the running task manager:

~~~json
{
  "tasks": [
    {
      "task_id": "generated-task-id",
      "action": "dns",
      "label": "DNS check",
      "state": "completed"
    }
  ]
}
~~~

The abbreviated object illustrates the collection structure. Actual entries contain the complete snapshot fields.

Task records belong to the current application process. This endpoint does not provide persistent task history.

## Retrieve one task

~~~http
GET /api/tasks?id=generated-task-id
~~~

Returns the matching task snapshot with `200 OK`. An unknown ID returns `404 Not Found`. A missing or blank `id` parameter returns `400 Bad Request`.

## Request cancellation

~~~http
POST /api/tasks/cancel?id=generated-task-id
X-NetLab: 1
~~~

Example using curl:

~~~powershell
curl.exe -X POST "http://127.0.0.1:8765/api/tasks/cancel?id=generated-task-id" -H "X-NetLab: 1"
~~~

An accepted cancellation request returns `202 Accepted` and the updated task snapshot.

Cancellation is cooperative:

- A queued task is marked `cancelled`.
- A running task receives a cancellation request. Its action must stop before the task manager can mark it `cancelled`.
- A task that has already reached a terminal state cannot be cancelled.

A `202` response means the cancellation request was accepted; it does not guarantee that running work has already stopped. Retrieve the task again to observe its final state.

## Error responses

Errors use a JSON object with an `error` message, except that a conflict response also includes the current task snapshot.

| HTTP status | Meaning |
|---|---|
| `400 Bad Request` | Invalid JSON, invalid request fields, missing task ID, or invalid action |
| `403 Forbidden` | Host/client validation failed, or a POST omitted `X-NetLab: 1` |
| `404 Not Found` | Unknown endpoint or task ID |
| `409 Conflict` | Cancellation requested for a task that is already terminal |
| `413 Payload Too Large` | Request body exceeds the server's 100 MB limit |
| `429 Too Many Requests` | Background task queue is full |
| `503 Service Unavailable` | Task manager is shutting down |
| `500 Internal Server Error` | Unexpected server-side failure |

For `409`, the response includes both an `error` message and the current `task` snapshot.

For `429` and `503`, wait or reconnect as appropriate before retrying. Avoid blindly resubmitting an operation if you cannot determine whether an earlier request was accepted.

## Execution limits and integration notes

The task manager currently uses four worker threads and a waiting queue with a capacity of sixteen tasks. A full waiting queue rejects new work with `429`; it does not silently discard the new submission.

The API does not currently expose task deletion, durable task history, or a separate progress-update endpoint. Progress and message fields are present in the task model, but an action must explicitly update them for meaningful progress reporting.

Existing synchronous application endpoints remain available. This task API adds background execution; it does not replace those endpoints.