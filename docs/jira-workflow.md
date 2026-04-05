# Jira Workflow for UIDAI Secure Face Auth

## Board columns
- `To Do`
- `In Progress`
- `Testing`
- `Done`

## Definition of each state
- `To Do`: scoped, accepted task with clear owner.
- `In Progress`: active implementation.
- `Testing`: code complete, QA/security validation in progress.
- `Done`: merged, CI green, and validated.

## Transition rules
- `To Do` -> `In Progress`: owner assigned and branch created.
- `In Progress` -> `Testing`: PR opened and implementation complete.
- `Testing` -> `Done`: CI pass + review approved + merge completed.
- `Testing` -> `In Progress`: failed tests, security concerns, or review change requests.

## Sprint sample tasks
- `AUTH-101`: Persist users and auth sessions in SQLite repository layer.
- `AUTH-102`: Add E2E auth flow tests (session -> captcha -> passkey -> auth result).
- `AUTH-103`: Add tamper/replay security tests for model wrap key path.
- `AUTH-104`: Harden API logging and consistent JSON error handling.
- `AUTH-105`: Add deployment assets (`Dockerfile`, `gunicorn`, env template).
- `AUTH-106`: Define branch strategy and PR policy docs.
