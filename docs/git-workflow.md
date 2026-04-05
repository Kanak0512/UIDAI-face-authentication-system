# Git Workflow: Feature -> Develop -> Main

## Branch roles
- `feature/*` or `codex/*`: isolated implementation work.
- `develop`: integration branch for tested features.
- `main`: production-ready branch only.

## PR flow
1. Create branch from `develop`.
2. Open PR: `feature/*` -> `develop`.
3. Merge only when CI is green and review is approved.
4. Open release PR: `develop` -> `main`.
5. Tag release after `main` merge.

## Required merge conditions
- CI status checks must pass:
  - `Python CI / test`
- No unresolved review comments.
- At least 1 reviewer approval.
- No direct pushes to `main` and `develop`.

## Suggested branch protection (GitHub settings)
- Protect `main` and `develop`.
- Require pull request before merging.
- Require status checks to pass before merging.
- Require linear history (optional but recommended).
- Restrict force pushes and deletions.

## Commit naming
- `feat: ...` for features
- `fix: ...` for bug/security fixes
- `test: ...` for test additions
- `docs: ...` for documentation/process changes
