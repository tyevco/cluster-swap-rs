# cluster-swap-rs

Shares a pool of Claude Code accounts across K3s worker pods. One controller
owns the credentials and leases accounts to pods. An agent in each pod writes
the leased account into Claude Code's files.

It is built on [`claude-swap-rs`](https://github.com/tyevco/claude-swap-rs)'s `cswap-core`, which supplies Claude
Code's credential paths, its `proper-lockfile` lock protocol, atomic writes and
the OAuth refresh.

## Why

Running a separate `claude-swap` in each pod breaks down in three ways:

- **Refresh races.** Refresh tokens are single-use. When two pods refresh the
  same account, the slower one is left with a dead token (`invalid_grant`).
- **Thundering herd.** When pods hit a rate limit at the same time, they all
  jump to the same next account.
- **Torn writes.** A running Claude Code can read a half-written credential
  file, or a credential that doesn't match the `oauthAccount`.

## How it works

```
                 Secrets (one per account)          Pods (app=herdr-worker)
                          │ watch / patch                │ watch / annotate
                 ┌────────▼──────────────────────────────▼────────┐
                 │            cluster-swap-controller             │
                 │ lease manager · cooldowns · fallback guard     │
                 │ single-writer OAuth refresh (T-30m)            │
                 └────────▲───────────────────────────────────────┘
          SSE lease stream │  rotate / use / status
                 ┌────────┴────────┐
                 │  cswap-agent    │ (one per pod) → ~/.claude/.credentials.json
                 │  + cswap CLI    │                 ~/.claude.json  "oauthAccount"
                 └─────────────────┘
```

**Leases** (`crates/controller/src/lease_manager.rs`)

- An account is *available* when it isn't cooling down, has fewer than
  `max-pods` leases, and has a healthy token.
- Fallback accounts are used only when no primary account is available. As
  soon as a primary frees up, pods move back off the fallback.
- New leases go to the account with the fewest leases, then the lowest
  priority number.
- When a pod reports a rate limit, the account cools down for the whole
  cluster and every pod on it moves at once. A report naming an account the
  pod has already left has no effect.
- A cooldown lasts at most `MAX_COOLDOWN_SECS` (5 hours), whatever reset
  time the report names.
- **Proactive:** every `USAGE_POLL_SECS` (5 minutes) the controller reads each
  healthy account's 5-hour and weekly usage. An account at or over
  `NEAR_LIMIT_FIVE_HOUR_PCT` (90) or `NEAR_LIMIT_SEVEN_DAY_PCT` (95) is **near
  its limit**: it is picked last, and unpinned pods on it move to an account
  of the same kind that is not, so they rarely hit a limit at all. It stays
  usable when nothing better is free, and pods never move onto a fallback for
  it. `status` shows each account's `five_hour_pct`, `seven_day_pct` and
  `near_limit`. A pod moves on its next request (its agent writes the new
  login); the rate-limit report above still covers what the poll misses.
- A worker pod's reports are rate-limited: at least 5 minutes apart and at
  most 3 an hour. A report past the limit only moves that pod and cools
  nothing. A pod may also move itself (`next`, `use`, or an over-limit
  report) at most 12 times an hour; past that it gets `429`. The operator
  token is not limited.
- Leases are stored in pod annotations, so pods keep their account across a
  controller restart.

**Owners: each teammate on their own seats**

- An account Secret may carry the label `cluster-swap.dev/owner-slug: <slug>`,
  and a worker pod the label `herdr.dev/owner-slug: <slug>` (the label name is
  `POD_OWNER_LABEL`).
- A pod with an owner is leased **only** accounts with the same owner slug,
  fallback accounts included. An owned account is never leased to another
  owner's pod or to an unowned pod — not by placement, rotation, `cswap use`,
  or a lease restored from an annotation after a restart.
- Every rule above runs inside the owner's accounts: the fallback guard
  ("no primary available" means none of *this owner's*), spread, cooldowns,
  rotation, and the move back off a fallback. An owner whose accounts are all
  cooling, full or unhealthy waits (its pod's `account-healthy` turns
  `"false"`) rather than borrowing anyone else's.
- **Lane 2 pools** (herdr-deploy `add-pool.sh`): a pod with the label
  `herdr.dev/pool: <pool>` (`POD_POOL_LABEL`) is owned by `pool.<pool>`,
  whatever owner label it carries; people's slugs have no `.`, so a pool
  and a person can never share an owner. Label the seats meant for that pool
  `cluster-swap.dev/owner-slug: pool.<pool>`: they go to its pods only, and
  its pods get nothing else. Pool pods run as their pool's own
  ServiceAccount, so `WORKER_SERVICE_ACCOUNT` takes a comma-separated list
  with a trailing `*` for a name prefix:
  `herdr:herdr-worker,herdr:herdr-pool-*`.
- Pods without an owner share the accounts without an owner, as before.
  `CSWAP_REQUIRE_OWNER=true` leases nothing to unowned pods (and withdraws
  what they hold).
- Changing either label takes effect at the next reconcile: a lease the pod's
  owner may no longer hold is dropped and the pod is placed again.
- **Withdrawn means removed.** When a lease is taken back because the pod may
  no longer hold that account (a label changed, `CSWAP_REQUIRE_OWNER`, or an
  owner conflict), the pod's agent gets `unassigned` with `revoke: true` and
  removes `claudeAiOauth` from `.credentials.json` and `oauthAccount` from
  the global config, under Claude Code's locks; running sessions lose the
  account at once. A lease lost only because the owner's accounts are
  cooling, full or unhealthy keeps the files, as before. An agent older than
  this change ignores `revoke` and keeps the token until it expires (at most
  the token's lifetime, since only the controller refreshes).
- **Duplicate Secrets.** Two Secrets with the same `accountUuid` and the same
  owner: the first by name is used, the other is set aside and takes over if
  the first is deleted. With **different owners** the account is leased to
  nobody (holders are withdrawn) until one Secret is deleted or relabelled;
  the controller logs an error and the operator's `status` shows the account
  unavailable with the other Secret's name. A Secret never inherits the
  in-memory credential of another owner's Secret. To hand a login that is
  already in a shared Secret to a teammate, **relabel that Secret** (or
  delete it after exporting the owned one), rather than leaving both.
- Slot names only need to be unique per owner: `cswap use` and restoring a
  lease after a restart look a slot up among the pod's own accounts, and
  another owner's slot is reported exactly like a missing one.
- The operator's `status` shows each account's owner; a pod's view does not,
  and its `pool` counts cover only its owner's accounts and pods (the unowned
  ones for an unowned pod).

**Moving a running pod onto owners.** A pod and its accounts change owner
together or not at all: label the pod first and it is withdrawn from the
unowned account it holds; label the Secrets first and the unowned pod is
withdrawn from them. The two labels have different keys, so run the two
commands back to back:

```sh
kubectl -n herdr label secret <s1> <s2> cluster-swap.dev/owner-slug=<slug>
kubectl -n herdr label pod <pod> herdr.dev/owner-slug=<slug>   # and the StatefulSet template
```

Between them the pod shows `account-healthy: "false"` and its credential is
removed; the next reconcile writes the owned account back. Do it while no
session is mid-request.

**Refresh** (`crates/controller/src/refresher.rs`)

- The controller is the only process that refreshes tokens. It refreshes
  30 minutes before expiry, which is well before Claude Code's own 5-minute
  refresh buffer.
- After a refresh, the new token goes into memory first, then to the pods,
  then to the Secret. If the Secret patch fails, it is retried on every tick.
- If the account's credential changes while a refresh is in flight (a
  re-login lands in the Secret), the refresh's result is discarded, success
  or failure.
- **Pods never receive the refresh token.** The credential in a lease has
  `claudeAiOauth.refreshToken` removed; Claude Code runs on the access token
  alone, and the controller pushes the next one 30 minutes before the old
  one expires. A pod's Claude Code therefore cannot refresh, and nothing a
  pod sends can replace the controller's credential (the old
  `sync-token` route is gone).

**Who may call** (`crates/k8s-auth`, `crates/controller/src/server.rs`)

- Each worker pod runs as the `herdr-worker` ServiceAccount and presents a
  projected token whose audience is `cluster-swap`
  (`/var/run/secrets/herdr/cluster-swap/token`, re-read on every request).
  The controller checks it with a `TokenReview` and takes the caller's pod
  name from the token. Verdicts are cached for a minute, keyed by the
  token's SHA-256.
- A pod acts only for itself. A different pod name in the path or in
  `?pod=` gets `403`. A pod streams only while the pod watcher knows it (it
  matches `POD_SELECTOR`), and holds at most 4 streams at once.
- `cswap use` respects `max-pods` like any other lease.
- `status` for a pod shows its own lease and account and its owner's pool
  counts (`pool`), not other accounts or pods.
- The shared `CLUSTER_SWAP_TOKEN` is the **operator** credential: full
  access to every pod and the full status. Use it from the control plane
  (`kubectl port-forward`, or `kubectl exec` into the controller); never
  give it to a worker pod.
- `--auth shared` accepts only the shared token, and every holder is the
  operator (tests and local runs).

**Writes** (`crates/agent/src/writer.rs`)

- The agent takes Claude Code's credential lock and config lock, then writes
  `.credentials.json` with an atomic temp-file rename (mode 0600).
- In the global config it replaces only the `oauthAccount` key and leaves
  every other key alone.
- It respects `CLAUDE_CONFIG_DIR`.
- The lease stream uses TCP keep-alive, and the agent reconnects when the
  stream is silent for 60 seconds (the controller sends a keep-alive every
  15).

## Pod annotations (the scheduler contract)

| Annotation | Value |
|---|---|
| `cluster-swap.dev/active-account` | slot name of the pod's lease (removed when it has none) |
| `cluster-swap.dev/account-healthy` | `"true"` while the pod holds an account, `"false"` while it waits for one |

Schedulers such as herdr-cluster should avoid placing new sessions on a pod
whose `account-healthy` is `"false"`.

## Deploy

```sh
kubectl create namespace herdr
kubectl apply -f deploy/rbac.yaml
# The operator token: for you, never for worker pods.
kubectl -n herdr create secret generic cluster-swap-auth --from-literal=token="$(openssl rand -hex 32)"
kubectl apply -f deploy/controller.yaml

# On a machine logged in to each account in turn (e.g. after `cswap switch N`):
cswap export-k8s-secret --name claude-account-1 --namespace herdr --priority 10 | kubectl apply -f -
cswap export-k8s-secret --name claude-fallback --namespace herdr --fallback | kubectl apply -f -
# A teammate's own seat: leased only to pods labelled herdr.dev/owner-slug=<slug>.
cswap export-k8s-secret --name claude-<slug>-1 --namespace herdr --owner <slug> | kubectl apply -f -
```

To add the agent to your worker pods, see `deploy/worker-sidecar.yaml`: the
pods run as the `herdr-worker` ServiceAccount and mount a projected token
with audience `cluster-swap`. The controller's ServiceAccount needs `create`
on `tokenreviews` (the `herdr-tokenreview` ClusterRole in
`deploy/rbac.yaml`). For the Secret format, see `deploy/secret-example.yaml`.

**After you export an account, stop using it locally.** The controller now
refreshes it, and a local Claude Code refresh would spend the same token.

### Controller settings (flags or environment)

| Env | Default | |
|---|---|---|
| `NAMESPACE` | service account's | |
| `POD_SELECTOR` | `app=herdr-worker` | which pods get leases |
| `POD_OWNER_LABEL` | `herdr.dev/owner-slug` | pod label naming its owner slug |
| `CSWAP_REQUIRE_OWNER` (`--require-owner`) | `false` | lease nothing to pods without an owner |
| `ACCOUNT_SELECTOR` | `cluster-swap.dev/account=true` | |
| `CLUSTER_SWAP_TOKEN` | required with `shared` | the operator's bearer token (full access) |
| `AUTH_MODE` (`--auth`) | `k8s` | `k8s`: pods by projected token + TokenReview; `shared`: the operator token only |
| `TOKEN_AUDIENCE` | `cluster-swap` | audience worker tokens must carry |
| `WORKER_SERVICE_ACCOUNT` | `system:serviceaccount:herdr:herdr-worker` | the only ServiceAccount accepted as a pod |
| `DEFAULT_MAX_PODS` | `1` | for Secrets without `max-pods` |
| `DEFAULT_COOLDOWN_SECS` | `3600` | when a report has no reset time |
| `REFRESH_AHEAD_SECS` | `1800` | |
| `TICK_SECS` | `30` | reconcile / refresh check |
| `MAX_COOLDOWN_SECS` | `18000` | longest cooldown a report can set |
| `USAGE_POLL_SECS` | `300` | how often each account's usage is read (`0`: off, no proactive moves) |
| `NEAR_LIMIT_FIVE_HOUR_PCT` | `90` | 5-hour usage at which an account is near its limit (`0`: ignore) |
| `NEAR_LIMIT_SEVEN_DAY_PCT` | `95` | weekly usage at which an account is near its limit (`0`: ignore) |
| `RATE_LIMIT_REPORT_INTERVAL_SECS` | `300` | a pod's reports at least this far apart |
| `RATE_LIMIT_REPORTS_PER_HOUR` | `3` | a pod's cooling reports per hour |
| `POD_MOVES_PER_HOUR` | `12` | moves a pod may ask for itself per hour |

## CLI (inside a worker pod)

```sh
cswap status [--json]                 # pool, leases; * marks this pod's account
cswap next                            # move to another account (no cooldown)
cswap use acct-primary-2              # pin this pod to a slot
cswap report-limit [--reset-at TS]    # cool the current account cluster-wide and move
```

The CLI reads `CLUSTER_SWAP_URL`, `CLUSTER_SWAP_TOKEN_FILE` (the pod's
projected token, re-read on every request; wins over the next one),
`CLUSTER_SWAP_TOKEN` (the operator's token, outside worker pods) and
`POD_NAME` (falling back to `HOSTNAME`). In a pod, `status` shows only this
pod's account and the pool's counts. To rotate automatically when a session hits a limit, call
`cswap report-limit` from a Claude Code hook or from herdr-agent.

## GitHub token broker (`crates/github-broker`)

`cluster-github-broker` holds a GitHub App's private key and gives worker
pods hour-long installation tokens, so no long-lived GitHub credential
reaches a pod.

| endpoint | reply |
|---|---|
| `GET /v1/github/token?repo=<owner>/<name>` | a token limited to that one repository |
| `GET /v1/github/token?owner=<login>` | a token for the owner's whole installation |
| `GET /v1/github/identity` | the App's bot as a git author |

- **Who may call.** As for the controller: a worker pod presents its
  projected token with audience `github-broker`
  (`/var/run/secrets/herdr/github-broker/token`, client env
  `GITHUB_BROKER_TOKEN_FILE`), checked with a `TokenReview`;
  `GITHUB_BROKER_TOKEN` is the operator's. Every token issued is logged with
  the pod and the owner and repository (never the token).
- **Least privilege.** Every token is minted with `GITHUB_TOKEN_PERMISSIONS`
  (default `{"contents":"write","pull_requests":"write","metadata":"read","issues":"write"}`:
  no workflows, no administration). Ask with `repo=` to also limit it to one
  repository; prefer that. Owners must match `^[A-Za-z0-9-]+$`, repository
  names `^[A-Za-z0-9._-]+$`.
- **Caching.** Tokens are cached per (installation, repository) and minted
  again 10 minutes before expiry, one mint per key at a time. An owner the
  App is not installed on is remembered for a minute, and installations are
  listed again at most once a minute, so a newly installed account can take
  up to a minute to appear.
- **Deploy.** The broker now needs its own ServiceAccount with its token
  mounted (to call the API) and the `herdr-tokenreview` ClusterRole bound to
  it.

| Env | Default | |
|---|---|---|
| `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY_FILE` | required | the App |
| `GITHUB_DEFAULT_OWNER` | | owner when a pod names none |
| `GITHUB_TOKEN_PERMISSIONS` | see above | JSON object of permission → `read`/`write` |
| `GITHUB_BROKER_TOKEN` | required with `shared` | the operator's bearer token |
| `AUTH_MODE` (`--auth`) | `k8s` | `k8s` or `shared` |
| `TOKEN_AUDIENCE` | `github-broker` | |
| `WORKER_SERVICE_ACCOUNT` | `system:serviceaccount:herdr:herdr-worker` | |
| `GITHUB_API_URL` | `https://api.github.com` | GitHub Enterprise: `https://<host>/api/v3` |

## Caveats

- **Sharing an account (`max-pods` > 1).** Pods on the same account share
  one login. Since only the controller holds the refresh token, sharing no
  longer risks a pod spending it; the default of 1 still keeps one Claude
  Code per account's usage limits.
- **Controller outages near expiry.** Pods hold only an access token. If
  the controller is down from 30 minutes before a token expires until after
  it expires, Claude Code in the pods on that account stops authenticating
  until the controller is back and pushes a fresh token.
- **Single replica.** The controller is the only refresher, so run exactly one
  (`replicas: 1`, `strategy: Recreate`). It doesn't use leader election.
- **Unsaved refresh on restart.** If the controller restarts after a refresh
  but before the Secret patch succeeds, the Secret still holds the spent
  refresh token, and the account fails with `invalid_grant`. To fix it, log in
  again and re-export.
- **Plain HTTP.** Traffic inside the cluster is plain HTTP with a bearer token.
  Add a NetworkPolicy, or a service mesh for TLS, if pods share the cluster
  with untrusted workloads.
- **A pod can still reach accounts with room.** `cswap next` and `cswap use`
  are the point of the CLI, so a pod can move itself onto any account with a
  free slot and receive its credential.
- **`status --json` format.** This is cluster-swap's own schema (`ClusterStatus`
  in `crates/proto`), not claude-swap's `list --json` contract.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

Building on Windows needs the MSVC build tools. Building under WSL or Linux
works as is.
# cluster-swap-rs
