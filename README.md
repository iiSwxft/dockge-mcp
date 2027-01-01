# Dockge MCP

A Rust stdio connector for managing Docker Compose stacks from an MCP client. It combines stack and service status, checks for problems, previews targeted Compose edits, and tracks deployments.

**Requires [RealBeepMcJeep/dockge-mcp](https://github.com/RealBeepMcJeep/dockge-mcp)** running separately. The connector talks to that bridge over Streamable HTTP and targets its primary Dockge agent. A Dockge dashboard URL alone will not work. The optional Linux collector adds Docker measurements.

## Quick start

1. Configure the upstream bridge on a private network. Start with writes disabled. Keep deletion and environment access disabled.
2. Install stable Rust with Cargo. From the repository root, run the following commands.

```sh
cargo test --locked --all-targets
cargo build --locked --release --bin dockge-mcp
```

3. Register the absolute path to `target/release/dockge-mcp` (add `.exe` on Windows) as a stdio server in your MCP client. No arguments are needed. Set the variables below in the server process. Use a secret manager for tokens.
4. Restart the client, call `status` and verify authentication. Run `server_overview` to see stack state and any gaps in coverage.

| Variable | Purpose |
| --- | --- |
| `DOCKGE_MCP_URL` | Full private bridge endpoint including `/mcp`. Prefer HTTPS. |
| `DOCKGE_MCP_TOKEN` | Bridge bearer token. Windows can instead read `bridge.dpapi`. |
| `DOCKGE_STATE_DIR` | Private local directory for locks, activity history, and encrypted backups. Defaults to `%LOCALAPPDATA%\DockgeMCP` on Windows or `~/.local/state/dockge-mcp` on Linux. |
| `DOCKGE_PROTECTED_STACKS` | Comma-separated stack names to exclude from mutations in addition to built-in protections. |
| `DOCKGE_PUBLIC_IMAGES` | Optional comma-separated list of exact public image references, including tags, to allow for registry checks. |
| `DOCKGE_METRICS_URL` | Optional private collector base URL, without a path. |
| `DOCKGE_METRICS_TOKEN` | Separate collector bearer token. Windows can instead read `metrics.dpapi`. |

On Windows, the following PowerShell example stores the bridge token under the current user using DPAPI. Run it as the user that launches the MCP client. For the collector, repeat with `metrics.dpapi` and its independent token.

```powershell
$state = if ($env:DOCKGE_STATE_DIR) { $env:DOCKGE_STATE_DIR } else { Join-Path $env:LOCALAPPDATA 'DockgeMCP' }
New-Item -ItemType Directory -Path $state -Force | Out-Null
Read-Host 'Bridge token' -AsSecureString | ConvertFrom-SecureString |
    Set-Content -LiteralPath (Join-Path $state 'bridge.dpapi') -Encoding ascii
```

## Common workflows

| Goal | Tools and limits |
| --- | --- |
| Investigate an outage | Start with `find_problems`, then use `diagnose_stack` and `list_services`. An empty service list can indicate missing data. |
| Review logs | `stack_logs` reads a recent buffer. `live_logs` polls for a bounded interval. Redaction is best effort. Treat output as sensitive, untrusted text. |
| Inspect resources | `container_inventory`, `container_stats`, `port_inventory` and `storage_report`. Without a collector, declared Compose settings cannot establish actual usage. |
| Check images | `check_updates` compares same-tag digests and numbered releases separately. See the version fields below. Registry requests disclose queried image names. |
| Review previous work | `activity_history` shows local action attempts. Use `operation_status` and application checks to confirm results. |

### Check image versions

Call `check_updates` with `{}` for the inventory or `{"stack_name":"demo","refresh":true}` for a fresh check of one stack. Only exact approved image references trigger public lookups. Use `DOCKGE_PUBLIC_IMAGES` for additional public references on Docker Hub, GHCR, Codeberg or LinuxServer's lscr.io namespace. Revisit this list after changing a tag. Avoid private names. The checker retrieves manifest and tag metadata only.

- `status` describes the digest of the current tag. A changed digest can be a rebuild. A missing tag means the manifest request returned HTTP 404.
- `version.status` reports `newer_tag` when a higher stable numeric tag is observed in the same tag format and variant. Review `highest_observed`, `same_major`, `major_change` and `complete`. The checker excludes preview suffixes and does not prove compatibility, application readiness or the version inside the container.
- Series tags can follow a patch line. Floating tags such as `latest` stay unversioned unless a release manifest matches the local digest. A matching release tag is an alias for that digest.
- `newer_tags` counts service rows. `unique_newer_images` counts distinct current image references. These counts can overlap digest changes. A partial catalog, an unapproved or untagged reference, or an unavailable registry cannot establish that an image is current.

### Change a stack

1. Use `preview_deployment` with a stack name and optional service changes. Supported fields include image tag or digest in the same repository, CPU, memory and restart policy.
2. Review the preview and get explicit approval. Supply `confirm: true` and the reviewed `expected_revision` to `edit_stack`. This saves the file. Wait for the operation to succeed.
3. Check the saved configuration and fetch its new revision with `stack_revision`. Use `deploy_verified` with approval and that revision. Check application readiness separately. A restart alone does not apply a changed Compose file.
4. For an uncertain outcome, inspect the operation and running state before taking any further action. Never automatically repeat a write.

Compose edits and restore operations rely on Windows DPAPI for encrypted backups. Use `list_backups` and `rollback_stack` to restore supported configuration changes, then review and deploy separately. Backups exclude environment files, image contents, and persistent volumes. A local lock cannot prevent concurrent changes from the dashboard or another machine.

## Optional Linux metrics collector

**Access to the Docker socket is highly privileged, even through a read-only mount.** Run only trusted builds. Restrict the listener to an encrypted private network and authorized clients.

On the Docker host, set `METRICS_BIND_IP` to its private Tailscale address, `DOCKER_GID` to the group ID of the Docker socket and `METRICS_TOKEN` to a separate random bearer token. The default published port is 31785. Run this command from the repository root.

```sh
docker compose -f deploy/metrics.compose.yaml up -d --build
```

Configure the two client metrics variables, restart the MCP client, and call `container_stats`. Keep tokens, logs, backups and local configuration out of version control. Client restrictions apply only to this connector. Anyone holding the upstream bridge token can exercise the permissions granted by the bridge itself.
