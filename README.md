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
          SSE lease stream │  rotate / use / status / sync-token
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
- Leases are stored in pod annotations, so pods keep their account across a
  controller restart.

**Refresh** (`crates/controller/src/refresher.rs`)

- The controller is the only process that refreshes tokens. It refreshes
  30 minutes before expiry, which is well before Claude Code's own 5-minute
  refresh buffer.
- After a refresh, the new token goes into memory first, then to the pods,
  then to the Secret. If the Secret patch fails, it is retried on every tick.
- If a pod's Claude Code refreshes on its own anyway, the agent sees the newer
  token and posts it back. The controller adopts it if its `expiresAt` is
  later.

**Writes** (`crates/agent/src/writer.rs`)

- The agent takes Claude Code's credential lock and config lock, then writes
  `.credentials.json` with an atomic temp-file rename (mode 0600).
- In the global config it replaces only the `oauthAccount` key and leaves
  every other key alone.
- It respects `CLAUDE_CONFIG_DIR`.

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
kubectl -n herdr create secret generic cluster-swap-auth --from-literal=token="$(openssl rand -hex 32)"
kubectl apply -f deploy/controller.yaml

# On a machine logged in to each account in turn (e.g. after `cswap switch N`):
cswap export-k8s-secret --name claude-account-1 --namespace herdr --priority 10 | kubectl apply -f -
cswap export-k8s-secret --name claude-fallback --namespace herdr --fallback | kubectl apply -f -
```

To add the agent to your worker pods, see `deploy/worker-sidecar.yaml`. For
the Secret format, see `deploy/secret-example.yaml`.

**After you export an account, stop using it locally.** The controller now
refreshes it, and a local Claude Code refresh would spend the same token.

### Controller settings (flags or environment)

| Env | Default | |
|---|---|---|
| `NAMESPACE` | service account's | |
| `POD_SELECTOR` | `app=herdr-worker` | which pods get leases |
| `ACCOUNT_SELECTOR` | `cluster-swap.dev/account=true` | |
| `CLUSTER_SWAP_TOKEN` | required | bearer token |
| `DEFAULT_MAX_PODS` | `1` | for Secrets without `max-pods` |
| `DEFAULT_COOLDOWN_SECS` | `3600` | when a report has no reset time |
| `REFRESH_AHEAD_SECS` | `1800` | |
| `TICK_SECS` | `30` | reconcile / refresh check |

## CLI (inside a worker pod)

```sh
cswap status [--json]                 # pool, leases; * marks this pod's account
cswap next                            # move to another account (no cooldown)
cswap use acct-primary-2              # pin this pod to a slot
cswap report-limit [--reset-at TS]    # cool the current account cluster-wide and move
```

The CLI reads `CLUSTER_SWAP_URL`, `CLUSTER_SWAP_TOKEN` and `POD_NAME` (falling
back to `HOSTNAME`). To rotate automatically when a session hits a limit, call
`cswap report-limit` from a Claude Code hook or from herdr-agent.

## Caveats

- **Sharing an account (`max-pods` > 1).** Pods on the same account share one
  login. This is safe as long as only the controller refreshes, which holds
  while it stays up and refreshes ahead of expiry. If a pod's Claude Code does
  refresh, the other pods are left with a spent refresh token until the agent
  syncs the new one (within about 5 seconds). The default of 1 avoids this.
- **Single replica.** The controller is the only refresher, so run exactly one
  (`replicas: 1`, `strategy: Recreate`). It doesn't use leader election.
- **Unsaved refresh on restart.** If the controller restarts after a refresh
  but before the Secret patch succeeds, the Secret still holds the spent
  refresh token, and the account fails with `invalid_grant`. To fix it, log in
  again and re-export.
- **Plain HTTP.** Traffic inside the cluster is plain HTTP with a bearer token.
  Add a NetworkPolicy, or a service mesh for TLS, if pods share the cluster
  with untrusted workloads.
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
