# Development and Verification

The root `.mise.toml` manages tool versions and 12 core tasks. From the repository root, run `mise install` to install Rust, Python, Helm, Docker Compose, and `cargo-nextest`. Helm checks also require system Ruby with its standard YAML library, and Docker image builds require the Docker CLI and a running daemon.

## Unified 3-Verb Command Grammar (`build` · `test` · `check`)

All local workflows use **three top-level verbs (`build`, `test`, `check`) paired with consistent target scopes (`affected`, `changed`, `<component|crate>`, `all`)**, with `scripts/ci/run.sh` handling component and gate dispatch (run `bash scripts/ci/run.sh --help` for full usage).

### Build (`build`)

| Command | Behavior |
| --- | --- |
| `mise run build` (default: `bins`) | Build all 11 MSA binaries (10 core binaries + optional `gamja-autopilot`; equivalent to `mise run build bins`) |
| `mise run build affected` | Build modified crates and their transitive reverse dependents |
| `mise run build changed` | Build only directly modified crates (`--changed-only`) |
| `mise run build web` | Build the dashboard React/Vite frontend bundle (`crates/dashboard/ui/dist`) |
| `mise run build <component\|crate>` | Build an individual MSA alias (such as `agent`, `autopilot`, `gw-s3`) or any workspace crate (such as `volume`, `pool`) |
| `mise run build all` | Build the entire Rust workspace (`cargo build --locked --workspace`) |
| `mise run build docker [component]` | Build all 11 per-component MSA Docker images into the current Docker daemon (or a single image when an alias is given) |

### Test (`test`)

| Command | Behavior |
| --- | --- |
| `mise run test` (default: `affected`) | **Dev inner loop**: test modified crates and transitive reverse dependents with `GAMJA_TEST_FAST_SYNC=1` |
| `mise run test changed` | **Fastest edit loop**: test only directly modified crates with `GAMJA_TEST_FAST_SYNC=1` (`--changed-only`) |
| `mise run test web` | Run the dashboard frontend Vitest unit and component suite |
| `mise run test <component\|crate>` | Test an MSA alias (such as `agent`, `autopilot`, `gw-s3`, `cli`) or any workspace crate (such as `volume`, `pool`, `s3`) under `--profile fast` (running `cli`/`gamja` builds all 11 MSA binaries first) |
| `mise run test:e2e` (`mise run test e2e`) | Run the multi-process 11-binary MSA E2E suite (`--profile e2e`; builds binaries automatically) |
| `mise run test:fast` (`mise run test fast`) | **Gate 1 (Full Fast)**: run all standard workspace tests in parallel with `GAMJA_TEST_FAST_SYNC=1` and `--profile fast` |
| `mise run test:durability` (`mise run test durability`) | **Gate 2 (Durability)**: run crash, `SIGKILL`, flush-barrier, recovery, and MSA E2E suites with real OS sync (`GAMJA_TEST_FAST_SYNC=0`) |
| `mise run test:heavy` (`mise run test heavy`) | **Gate 3 (Heavy Soak)**: run `#[ignore = "heavy: ..."]` long-duration and high-load stress tests with real OS sync (`GAMJA_TEST_FAST_SYNC=0`) |
| `mise run test all` | Run `test:fast` followed by `test:durability` sequentially (excluding `#[ignore]` heavy tests) |

### Check (`check`)

| Command | Behavior |
| --- | --- |
| `mise run check` (default: `affected`) | `cargo fmt --all --check` + `cargo clippy --all-targets -- -D warnings` on affected crates |
| `mise run check changed` | `cargo fmt --all --check` + `clippy -D warnings` on directly modified crates only |
| `mise run check <component\|crate>` | Run `clippy --all-targets -- -D warnings` on an individual MSA alias or workspace crate |
| `mise run check:fmt` (`mise run check fmt`) | Check Rust workspace formatting (`cargo fmt --all --check`) |
| `mise run check:lint` (`mise run check lint`) | Verify 11-binary MSA Cargo DAG isolation (`scripts/ci/dag.sh`) + full-workspace `clippy --all-targets -- -D warnings` |
| `mise run check:web` (`mise run check web`) | Run dashboard frontend TypeScript (`tsc`), Vitest suite, and Vite production build |
| `mise run check:deploy` (`mise run check deploy [docker\|helm]`) | Build all 11 MSA binaries, render Helm charts (`deploy/controller`, `deploy/helm`, `charts/csi`) and 2-Zone Docker Compose profiles (including `compose.autopilot.yaml`), and validate configs with real `check-config` binaries |
| `mise run check:all` (`mise run check all`) | Run `check:fmt` -> `check:lint` -> `check:deploy` sequentially |

### MSA Short Aliases (`<component>`)

The `<component|crate>` argument in `build`, `test`, and `check` accepts both the 11 MSA short aliases below and any workspace crate name (`volume`, `pool`, `s3`, `nfs`, `transport`, etc.).

| Alias | Cargo Package | Role |
| --- | --- | --- |
| `controller` | `gamja-controller` | Quorum HA · built-in CA · audit log |
| `agent` | `gamja-agent` | Storage owner · replication · online GC |
| `console-user` | `gamja-console` (`gamja-console-user` binary) | Stateless User Portal |
| `console-admin` | `gamja-console` (`gamja-console-admin` binary) | Stateless Admin Console · guarded admin · optional Autopilot proxy |
| `autopilot` | `gamja-autopilot` | Optional standalone AI Ops service (sole `GAMJA_AI_API_KEY` holder) |
| `gw-s3` | `gamja-gw-s3` | S3 protocol gateway |
| `gw-nfs` | `gamja-gw-nfs` | NFSv4 protocol gateway |
| `gw-registry` | `gamja-gw-registry` | OCI Registry gateway |
| `gw-webdav` | `gamja-gw-webdav` | WebDAV gateway |
| `gw-table` | `gamja-gw-table` | DynamoDB-compatible Table & Vector gateway |
| `csi` | `gamja-csi` | Block CSI Controller & Node |
| `cli` | `gamja` | Slim operator CLI · multi-process MSA E2E |

## Component-Based Development Loop (`scripts/ci/affected.py`)

`scripts/ci/affected.py` (pure Python 3.11+ standard library) combines `git diff --name-only <base>...HEAD`, staged/unstaged changes, untracked files, and `cargo metadata --no-deps --format-version=1` to select only affected crates, exposing four verbs: `build`, `test`, `lint`, and `list`, plus `ci-scope`, which prints the shared CI scope as `$GITHUB_OUTPUT` lines from the committed diff only. The required lint job computes it once. All other jobs consume this plan.

```sh
# Inspect affected crates
python3 scripts/ci/affected.py list

# Test / check modified crates + transitive reverse dependents (default dev loop)
mise run test
mise run check

# Fast test / check for directly edited crates only
mise run test changed
mise run check changed
```

- When a workspace-wide input changes (root `Cargo.toml`, `.config/nextest.toml`, `rust-toolchain*`, `.cargo/config*`, `clippy.toml`, `.github/workflows/ci.yml`, `crates/workspace-hack/**`, or the CI scope/planner inputs), it safely falls back to `--workspace` unless `--changed-only` is passed. Unknown CI paths (including deleted crate paths) still select full scope.
- CI diffs the event base and head commit IDs directly with NUL delimiters and rename detection disabled, preserving both sides of moves. It inspects locked all-feature Cargo metadata from isolated snapshots of both trees and unions reverse edges by workspace package name. Integration test inputs under `tests/` stay with their owner. The published JSON records paths, reasons, exclusions and the checkout SHA. Build, shard consumers and the required aggregate reject stale identities.
- `Cargo.lock`, root build inputs, workflows, shared harnesses and planner changes always select full validation, as do missing or incomplete diffs, unknown owners and resolution failures. Only explicitly inert inputs may produce an empty plan. Main and manual runs are full, and nightly remains independent.
- The non-Rust owner table (`NON_RUST_PACKAGE_INPUTS` in `affected.py`) maps exact files or directory prefixes to their CI consumers; an empty owner is explicitly inactive. Declared documentation-only paths remain empty scope. The current consumers are:

  | Input | CI owner |
  | --- | --- |
  | `crates/dashboard/web/**` | `web` gate (including the `console_binary_audit.sh --dist` cross-leak scan) and `dashboard` runtime tests only, without reverse closure or clippy. Mixed diffs touching dashboard Rust/UI files keep the normal reverse closure; local crates still select `dashboard`. |
  | `docs/openapi/gamja-console.yaml` | `gamja-console` package |
  | `deploy/**` | Contracts runtime guards and the deploy unit. Helm-only changes use Helm, with the ingress template also selecting id-vault. Docker-only changes use Compose and smoke. Shared inputs select both. |
  | `scripts/ci/deploy.py` | `deploy` and `metrics` fixed units (it owns the manifest and CLI selection parser), Compose smoke, and `contracts` runtime tests (`edge_deployment_env_keys_are_registered_in_model`), without clippy or reverse closure. |
  | `scripts/ci/deploy_edge.py` | `deploy` fixed unit and `contracts` runtime tests (`edge_deployment_env_keys_are_registered_in_model`). |
  | `scripts/ci/metrics.py`, `scripts/ci/test_metrics.py` | `metrics` fixed unit. |
  | `scripts/ci/seccomp_profile.py` | `deploy` fixed unit and Compose smoke, with no crate tests, clippy, or metrics unit. |
  | `scripts/ci/smoke_edge.sh` | Compose smoke and `contracts` runtime tests (`edge_deployment_env_keys_are_registered_in_model`), without clippy, reverse closure, `deploy`, or `metrics`. |
  | `scripts/ci/console_binary_audit.sh` | Console binary audit and web dist checks |
  | `drivers/**` | `gamja-csi`: `apps/csi/src/kernel_map.rs::kernel_decoder_matches_published_placement_and_relocated_lane` compiles `drivers/block/map.c` and `drivers/block/tests/map_check.c` with the driver headers. The CSI image also compiles the attach helper from `drivers/block/connect.c`, `map.c` and their headers (`deploy/docker/csi/Dockerfile`). The normal CSI reverse/spawn closure applies. |
  | `examples/**` | None: standalone RAG Python and TypeScript examples; no CI job invokes them. |
  | `apps/website/**` | Only `content/docs/**` selects the contracts documentation guards. |
- The Cargo reverse closure includes normal, dev, and build dependencies, not process-spawn edges. `packages` and `clippy_packages` do not acquire the CLI through a spawn edge. `SPAWN_BINARIES` in `affected.py` declares the CLI suite's exact sibling executables; `test_packages` adds the spawning consumer when a declared binary's Cargo package is affected. The same table supplies the required executable owners to `build_packages` and the CLI archive includes. The guard in `test_affected.py` scans literal calls and the forwarding helpers, rejecting undeclared or unresolved spawn names.
- `workspace-hack` joins nonempty CI Cargo build and clippy scopes to unify dependency features. The test graph excludes it.
- `deploy_binaries` and `metrics_binaries` normally contain only deployment-manifest binaries whose owners are in the Cargo closure (both console executables map to one package). Direct inputs to the `deploy` unit select all manifest binaries for native config validation and add their packages to the build. This leaves metrics and clippy scope unchanged. Select deploy and metrics for Cargo-selected binaries or for their own Python inputs; bench in the Cargo closure also selects metrics and sets `metrics_hotpath`. A leaf `apps/gw-sqs` change tests only `gamja-gw-sqs`, with no CLI E2E or hotpath benchmark. A `crates/sqs` engine change reaches agent and bench through Cargo, selecting the CLI tests and hotpath. Main pushes always select all testable packages, all manifest binaries, both fixed units, and full clippy.
- To focus on a specific binary or crate, run `mise run test <component|crate>` (for example, `mise run test agent` or `mise run test volume`).

## 3-Gate Workspace and CI Verification (`.config/nextest.toml`)

Nextest profiles (`e2e`, `fast`, `durability`, `heavy`) map 1:1 to `mise run test:<gate>` (passed via `--config-file .config/nextest.toml`).

| Gate | Command / Profile | `GAMJA_TEST_FAST_SYNC` | Scope & When to Run |
| --- | --- | --- | --- |
| **MSA E2E** | `mise run test:e2e` (`--profile e2e`) | `1` (dev/test only) | Multi-process 11-binary MSA E2E suite. **Fast cross-component integration check.** |
| **Gate 1 — Full Fast** | `mise run test:fast` (`--profile fast`) | `1` (dev/test only) | All standard workspace tests and multi-process MSA E2E suites. **Full functional, security, and boundary regression check before commit or PR.** |
| **Gate 2 — Durability** | `mise run test:durability` (`--profile durability`) | `0` (real OS sync) | Crash, `SIGKILL`, flush-barrier, commit-metrics, replacement, GC, failover, and MSA E2E suites. **Required before PR integration and whenever write-approval, `FLUSH`, writer-fencing, or recovery contracts change.** |
| **Gate 3 — Heavy Soak** | `mise run test:heavy` (`--profile heavy --run-ignored only`) | `0` (real OS sync) | High-load stress tests marked `#[ignore = "heavy: ..."]` (parallel large uploads, long random B+Tree mutations). **Runs in nightly CI (`schedule`) and after major storage-engine changes.** |

### `GAMJA_TEST_FAST_SYNC` Non-Production Safety Boundary

- `GAMJA_TEST_FAST_SYNC=1` is a **local dev/test-build-only optimization** and is completely excluded from production/release binaries at compile time.
- The `test-fast-sync` feature on `crates/volume` is enabled only in `[dev-dependencies]` across workspace crates and never enters the normal dependency graph.
- `crates/volume/src/device/direct_io/mod.rs` rejects release activation at compile time via `#[cfg(all(feature = "test-fast-sync", not(debug_assertions)))] compile_error!(...)`.
- When the environment variable is unset or `0`, test builds always perform real OS `fsync`/`fdatasync` (`io_uring` Fsync). Fault-injection hooks and flush accounting also remain active when fast-sync is enabled.

### GitHub Actions CI Integration (`.github/workflows/ci.yml`)

CI runs on GitHub-hosted `ubuntu-24.04` cloud runners with `mold`, Rust `1.99.1`, `cargo-nextest` `0.9.152`, Helm `4.3.1`, Docker Compose, Ruby, and Node `22`.

1. **`ci`** (`push` to `main`, `pull_request` to `main`, `workflow_dispatch`) cancels superseded heads per PR number or push ref. A full head runs six jobs with at most three simultaneous runners (web overlapping both shards). Only `Lint (DAG + clippy)` and `Test & Deploy (fast, durability, helm, compose)` are required. `python3 scripts/ci/pipeline.py check-workflow` fails the Lint job if the expanded upper bound differs from six, a required name changes, the test archives are not one `build` -> `test (N)` shard per job, or a `test (N)` job contains a Rust compile step (`cargo build`, `cargo test`, `cargo nextest archive`, `cargo clippy`, `sccache`, `RUSTC_WRAPPER`):
   - `lint` — computes the revision-bound plan and checks formatting for the selected Rust packages, or the workspace on full runs
   - `web` — only allocated for the dashboard closure, dist audit or full scope, `crates/dashboard/web` `npm ci` + concurrent `typecheck`, `build:verify`, Vitest, sticky-comment tests and `npm audit`, followed by `scripts/ci/console_binary_audit.sh --dist crates/dashboard/ui` to scan `dist-user` and `dist-admin` for cross-surface leaks using the single forbidden-string lists
   - The lint fan-out runs only for `steps.scope.outputs.lint` and includes scoped clippy with `--profile ci`, DAG and feature checks for manifests, workflow/filter gates and dependency audit/deny for full runs, the feature-isolated console binary audit and Compose smoke for affected entries in the harness component list or direct Compose inputs concurrently. The containerized smoke still uses its separate `ci-smoke` profile and isolated Cargo home; host linker flags are not forwarded.
   - `build` — consumes the same scope. One `cargo nextest list --cargo-profile ci --list-type binaries-only` compiles the selected test graph, exact spawn binaries and affected deploy/metrics binaries (integration-test targets ensure Cargo also builds every requested executable). No separate plain binary build. Staging fails with the full missing-binary list if any requested executable is absent from the graph or filesystem; only selected fixed-unit binaries enter `target/ci-bins`. The per-shard `cargo nextest archive` passes use exactly that graph, may only filter/compress, and fail if Cargo prints a `Compiling` line. The archive includes are generated from the single CI profile-directory constant in `pipeline.py ARCHIVE_INCLUDES` (CLI E2E sibling executables, `target/ci-bins` for deploy/metrics); no repo-level `archive.include` is set. The plan covers only in-scope units and carries the original scope, and archive membership is proved against it. A fixed-unit-only change with no binaries ships a plan without a Rust archive. Each active job's overlay `target/ci-shards/test-N` carries its archive, the plan `target/ci-archive/plan.json`, and runtime UI dist as needed. Uploads use `test-archive-N`, with metrics in `build-report-<run_attempt>`.
   - `test (1)`–`test (2)` — `needs: [build]`; use the build's active-job output and download only their own shard. The matrix contains only planned shards. Empty scopes skip build and test. Each active job runs the shipped plan under nextest's fast and durability profiles with `GAMJA_TEST_FAST_SYNC=1` and `0` respectively. The deploy and metrics units require it **unset**, since the staged CI-only binaries carry test cfgs. A failing RUSTC sentinel prevents any Rust compilation. The deploy unit passes `--binaries` to all native config checks while retaining binary-free render checks. Metrics restores the main snapshot before collecting, stats only `metrics_binaries`, and carries other sizes and unchanged hotpath telemetry from baseline; missing unchanged measurements are reported as unknown, not zero. Only the `metrics_hotpath` gate runs the benchmark and its nextest tests. If metrics are out of scope, the sticky PR comment says so instead of comparing. Reports and lists are uploaded as `test-report-<run_attempt>-N`, retained for 30 days.
   - `test-and-deploy` — always checks scope and the results of lint, web, build and the matrix without checkout. Only explicitly excluded work may skip. The external router handles review readiness.
   - **Compiler cache (#976)** — the workflow `env` defines `CI_CACHE_WRITE` once (`push` to `main`); every `actions/cache/save` also requires a successful head comparison against the live main ref, so pull requests and other events only restore `main`'s entries and create no compiler-cache entries of their own. `lint` and `build` use the sccache local-disk backend (`SCCACHE_DIR`, `SCCACHE_CACHE_SIZE=3G`), restored by `actions/cache/restore`. Lint computes one fingerprint over the root Cargo manifest and lockfile, CI workflow, Cargo config and Rust toolchain inputs. `pipeline.py compiler-cache-key` logs the ordered lookup: exact `sccache-<job>-<os>-<arch>-<fingerprint>-<main-sha>` (the PR base SHA on a pull request), then the same fingerprint prefix only. Each successful main push saves a new immutable snapshot under its revision on an exact-key miss; an older snapshot with a different fingerprint is never restored. The containerized smoke cache and metrics baseline follow the same write switch. The sccache GHA backend (`SCCACHE_GHA_ENABLED`), which writes one entry per object from every event, is banned. Both compiling jobs share one compile fingerprint from the workflow `env` (`RUSTFLAGS`, `CARGO_INCREMENTAL`) and the single pinned toolchain; debug info stays in `Cargo.toml` profiles. Both host compiling jobs install and verify mold and use `[profile.ci]` (inherits dev, `debug = 0`); local dev stays unchanged. The first main run with the new fingerprint re-seeds sccache and shifts the CI metrics baseline once; an unmerged PR rerun cannot seed its own compiler cache under #976. Measure warm reuse after that main seed, not by treating two pre-merge cold attempts as warm. Panic messages retain source file:line via caller locations, but symbolized backtrace frames lose file:line with CI debuginfo disabled. `check-workflow` fails on an ungated save, a combined `actions/cache` step holding `target`/`sccache` output, a job-level `RUSTFLAGS`/`CARGO_INCREMENTAL`/`CARGO_PROFILE_*` override, or a second toolchain pin
2. **`nightly`** (`schedule` / `workflow_dispatch`, `.github/workflows/nightly.yml`): builds the workspace and runs `test:heavy` (`--run-ignored only`) and `test:durability` with `GAMJA_TEST_FAST_SYNC=0`. It never runs on pull requests.

#### Test job packing (`scripts/ci/pipeline.py`, `scripts/ci/timings.json`)

- Cargo metadata selects workspace members. Each testable package starts as one LPT unit. A package whose modeled test wall exceeds 90s is split into nextest `count:k/N` shards on distinct jobs; each shard job lists all N partitions of the archived package and fails unless they are pairwise disjoint and their union equals the unpartitioned list.
- `timings.json` holds the measured execution cost of each unit (serial `fast`/`durability` nextest seconds and the longest single test of each), the runner CPU count, the `deploy`/`metrics` units, the fixed per-job setup (`job_setup_secs`, excluding the shard download), the compressed archive MiB of every archive content key (`archive_mib`: each package's test and non-test binaries, the metrics binary, each `ARCHIVE_INCLUDES` path as `include:<path>`) and the download-plus-extraction seconds per archive MiB (`archive_secs_per_mib`). Test jobs compile nothing, so there is no compile term. A job's modeled wall is setup + its own shard archive MiB (each content key once) × `archive_secs_per_mib` + its execution as `run-job` runs it (`job_exec`: whole packages share one nextest invocation per profile, so their longest tests overlap; each partition shard runs its own; `deploy` runs beside the tests holding one CPU; the `metrics` tail runs alone), so a job holding heavy archives (the MSA binaries, `target/ci-bins`) carries less test time. `pipeline.py plan` packs the in-scope units into two jobs by longest-processing-time over that wall model and refines with single moves and swaps; `check-workflow` fails if the max-min spread exceeds 15% or the full-scope units do not cover every package exactly once (which makes the union of both jobs equal to the unsharded run).
- New members start at zero cost automatically. Persist seeds with `python3 scripts/ci/pipeline.py seed-timings` until measured. Refresh the full-scope timing manifest from every attempt of a full main run (scoped unit costs are conservative full-scope estimates): download each `test-report-<attempt>-<job>` artifact into a directory of the same name (`gh run download <run> -n test-report-<attempt>-<job> -D test-report-<attempt>-<job>`), download each `build-report-<attempt>` the same way (its `shard_content_bytes` attribute every shard archive's compressed bytes to its content keys), save the raw logs with `gh run view <run> --attempt <attempt> --log` (the span of the `test` step `Download this job's shard archive, plan and runtime files` is the download time), and run `python3 scripts/ci/pipeline.py measure --reports 'test-report-*/job-report.json' --build-reports 'build-report-*/build-report.json' --log <attempt log> ...`; each unit keeps the slowest attempt observed.

## Docker and Deployment Config Checks

`mise run build docker` builds all 11 per-component images (`gamja-controller:local`, `gamja-agent:local`, `gamja-console-user:local`, `gamja-console-admin:local`, `gamja-autopilot:local`, `gamja-gw-s3:local`, `gamja-gw-nfs:local`, `gamja-gw-registry:local`, `gamja-gw-webdav:local`, `gamja-gw-table:local`, `gamja-csi:local`, `gamja-cli:local`). To build a single component image, run `mise run build docker <component>` (for example, `mise run build docker agent`); each image tag can be overridden via `GAMJA_*_IMAGE` environment variables.

The same step runs `python3 scripts/ci/seccomp_profile.py --check`, which regenerates `deploy/seccomp/gamja-io_uring.json` from the pinned Moby default seccomp profile (tag + SHA-256) plus exactly `io_uring_setup`, `io_uring_enter`, and `io_uring_register`, and fails on any diff. Run it without `--check` to rewrite the profile; never edit the JSON by hand. `deploy.py` also asserts that only the io_uring data-plane Compose services (storage/controller initializers, `gamja-controller`, `gamja-agent`) use that profile and that every other service keeps Docker's default. `deploy/helm/tests/check.py` asserts the same split for every Helm render: only the io_uring Pods (`gamja-agent`, `formatJob`, `inspectionJob`, `gamja-controller`) use the `Localhost` profile `gamja/gamja-io_uring.json`, every other Pod keeps `RuntimeDefault`, no Pod renders `Unconfined`, each chart's `files/seccomp/gamja-io_uring.json` and `files/seccomp/install-io_uring-profile.sh` are symlinks to `deploy/seccomp`, the installer ConfigMap is byte-identical to both files, and the shared installer script uses a per-run `mktemp` file with an atomic rename (never a fixed `.tmp` path).

Deployment validation (`mise run check deploy`, or `mise run check deploy helm` / `mise run check deploy docker`) builds all 11 MSA binaries and verifies rendered manifests using each component's actual `check-config` command. Compose rendering prefers the standalone CLI installed by mise and can be overridden with `GAMJA_COMPOSE_BIN`. To point at an existing binary directory directly, run `GAMJA_BIN_DIR=/path/to/target/debug mise exec -- python3 scripts/ci/deploy.py`. The default validates all manifest binaries; pass `--binaries gamja-gw-sqs,gamja-gw-s3` to require and check only those executables or `--binaries ""` for render-only checks.

Deployment validation never starts containers or applies resources to a cluster. Live PVC attachment, failover, and Ingress behavior must be verified in a target deployment environment.
