#!/usr/bin/env python3
"""Single-source-of-truth helpers for the six-job Gamja CI pipeline (#884, #934).

Subcommands:
  check-workflow   Verify workspace coverage, the LPT plan (spread, partitions) and the ci.yml
                   job topology (expanded PR job count <= 6, required names, one per-shard test
                   archive per `test (N)` job, no Rust compilation in any `test (N)` job).
  plan             Print the LPT plan for the two `test (N)` jobs, or one job with --job (from
                   the plan the `build` job shipped with --plan-file).
  build-archive    Compile selected test and spawn binaries ONCE (the `build` job), then
                   archive each `test (N)` job's binaries into its own nextest archive from the
                   LPT plan and prove every test binary landed exactly where the plan runs it.
  run-job          Run one `test (N)` job from its shard archive: its crate units (whole packages
                   or nextest partition shards) under both the fast and the durability profiles,
                   plus the deploy and metrics units when the plan assigns them. Rust compilation
                   is fenced off by a failing `RUSTC` sentinel.
  parallel         Run independent commands concurrently and fail if any of them fails.
  measure          Rewrite the manifest from CI run-job reports, JUnit and raw job logs, taking the
                   per-unit maximum over every attempt given.
  seed-timings     Add a zero seed for workspace packages missing from the manifest.
  compiler-cache-key  Resolve and log the main-only rolling compiler-cache restore keys.
  install-mold     Verify the pinned linker archive (cached or downloaded) before installation.
"""
from __future__ import annotations

import argparse
import ast
import glob
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from typing import Any, Callable

import affected

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TIMINGS_PATH = REPO_ROOT / "scripts" / "ci" / "timings.json"

# Upper bound including skipped checks and the expanded build plan.
TEST_JOBS = 2
PR_JOB_CAP = 6
TEST_MATRIX = "job: ${{ fromJSON(needs.build.outputs.active_jobs) }}"
MAX_SPREAD = 0.15
CPU_TARGET_PCT = 85.0
PR_JOBS: dict[str, str | None] = {
    "web": "Console Web (typecheck, build, test)",
    "lint": "Lint (DAG + clippy)",
    "build": "Build test archive (nextest)",
    "test": None,  # matrix job: GitHub names the checks `test (1)` .. `test (2)`
    "test-and-deploy": "Test & Deploy (fast, durability, helm, compose)",
}
REQUIRED_GATES = ("lint", "test-and-deploy")

# Fixed (non-package) units. `deploy`: deploy render, Helm and script smoke. `metrics`: CI
# metrics hotpath, ci_metrics tests, collect/compare and the sticky comment. Both consume the
# MSA binaries the `build` job staged into the archive (CI_BINS_DIR).
DEPLOY_UNIT = "deploy"
METRICS_UNIT = "metrics"
FIXED_UNITS = (DEPLOY_UNIT, METRICS_UNIT)

# A package unit whose modeled test wall exceeds this is split into nextest `count:k/N`
# partition shards placed on distinct jobs (smallest N that brings each shard under the
# threshold). Every shard lists all N partitions of its package from the archive before running
# its own, proving in-job that the shards are pairwise disjoint and their union is the
# unsharded list.
SPLIT_THRESHOLD_SECS = 90.0

# Per-shard build -> test hand-off (#934, #976). The `build` job compiles once, computes the LPT
# plan once, and stages one workspace overlay per test job under SHARD_STAGE_DIR/test-<N>: that
# job's nextest archive (only its own test binaries, `archive_filterset`), the plan it was cut
# from (PLAN_FILE) and the runtime files its units read (RUNTIME_FILES). Each overlay is
# uploaded as `test-archive-<N>`; `test (N)` downloads only its own into the workspace, which
# restores ARCHIVE_FILE and PLAN_FILE at their workspace-relative paths, and runs the shipped
# plan instead of re-deriving it.
ARCHIVE_ARTIFACT = "test-archive"
ARCHIVE_ARTIFACT_YML = ARCHIVE_ARTIFACT + "-${{ matrix.job }}"
ARCHIVE_FILE = "target/ci-archive/gamja-tests.tar.zst"
PLAN_FILE = "target/ci-archive/plan.json"
SHARD_STAGE_DIR = "target/ci-shards"
# nextest tool-config name carrying each shard's `archive.include` (lower priority than
# .config/nextest.toml, which therefore must not set `archive.include` itself).
ARCHIVE_TOOL = "gamja-ci"
# `archive_mib` manifest key of one ARCHIVE_INCLUDES path (`include:ci-bins`); package and fixed
# unit keys are `unit_archive_key`s. The `test` job step that downloads its shard (the planner's
# download cost is measured from this step's log span; `validate_workflow_ssot` pins the name).
INCLUDE_KEY_PREFIX = "include:"
DOWNLOAD_STEP = "Download this job's shard archive, plan and runtime files"
# Single-compression archive tuning (#976): cargo-nextest compresses the archive once with zstd;
# ci.yml uploads it with `compression-level: 0` (guarded by `validate_workflow_ssot`). Level 6 +
# `--zstd-long` (128 MiB window, within zstd's default decode limit) deduplicates repeated crates
# and staged binaries across the tar stream.
ARCHIVE_ZSTD_LEVEL = 6
ARCHIVE_ZSTD_ARGS: tuple[str, ...] = ("--zstd-level", str(ARCHIVE_ZSTD_LEVEL), "--zstd-long")
CI_CARGO_PROFILE = "ci"
CI_TARGET_DIR = f"target/{CI_CARGO_PROFILE}"
CI_BINS_DIR = "target/ci-bins"  # test-graph binaries staged for deploy and metrics
ARCHIVE_COMPILE_RE = re.compile(r"^\s*Compiling\s")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
UI_DIST_DIRS = ("crates/dashboard/ui/dist-user", "crates/dashboard/ui/dist-admin")

# Tokens that mean Rust compilation; none may appear in the `test` job or in run-job commands.
COMPILE_TOKENS = ("cargo build", "cargo test", "cargo nextest archive", "cargo nextest list", "cargo clippy", "sccache", "RUSTC_WRAPPER")
# Compiler-cache write authority and compile fingerprint (#976). CACHE_WRITE_ENV is defined once
# in the workflow `env:` as CACHE_WRITE_EXPR; every `actions/cache/save` step is gated on
# CACHE_WRITE_GUARD, and combined restore+save `actions/cache` steps may not hold compiler
# output (any event could write them). COMPILE_JOBS share the workflow-level FINGERPRINT_ENV and
# one pinned toolchain; no job or step may set a fingerprint variable of its own.
CACHE_WRITE_ENV = "CI_CACHE_WRITE"
CACHE_WRITE_EXPR = "${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}"
CACHE_WRITE_GUARD = "env.CI_CACHE_WRITE == 'true' && steps.main-head.outputs.current == 'true'"
COMPILER_CACHE_MARKERS = ("target", "sccache")
BANNED_CACHE_WRITERS = ("SCCACHE_GHA_ENABLED", "Swatinem/rust-cache")
COMPILE_JOBS = ("lint", "build")
# Fingerprint once in lint from the profile, dependency lock, workspace-hack manifest, pinned
# toolchain/linker workflow and Cargo config; the exact revision suffix makes immutable main
# snapshots refresh on pushes.
CACHE_FINGERPRINT_EXPR = "${{ hashFiles('Cargo.lock', 'Cargo.toml', 'crates/workspace-hack/Cargo.toml', '.github/workflows/ci.yml', '.cargo/config*', 'rust-toolchain*') }}"
CACHE_KEY_STEP = "python3 scripts/ci/pipeline.py compiler-cache-key"
CACHE_SUMMARY_STEP = "python3 scripts/ci/pipeline.py compiler-cache-summary"
CACHE_KEY_OUTPUT = "${{ steps.compiler-cache-key.outputs.key }}"
CACHE_PREFIX_OUTPUT = "${{ steps.compiler-cache-key.outputs.restore_prefix }}"
MOLD_VERSION = "3.0.0"
MOLD_SHA256 = "6c90d4a474c7c0409dfb575be03a5345878ac14fdba18de8b40fa58c60121189"
MOLD_RELEASE = f"mold-{MOLD_VERSION}-x86_64-linux"
MOLD_ARCHIVE = f"{MOLD_RELEASE}.tar.gz"
MOLD_CACHE_PATH = "${{ runner.temp }}/" + MOLD_ARCHIVE
MOLD_CACHE_KEY = f"mold-archive-v{MOLD_VERSION}-{MOLD_SHA256}-" + "${{ runner.os }}-${{ runner.arch }}"
MOLD_INSTALL_STEP = "python3 scripts/ci/pipeline.py install-mold"
# Lint scope (#976): `affected.py ci-scope` picks the clippy crate set and the console audit gate.
SCOPE_PR = 'python3 scripts/ci/affected.py ci-scope --base "$CI_BASE_SHA"'
SCOPE_FULL = "python3 scripts/ci/affected.py ci-scope --full"
LINT_CLIPPY_CMD = f'cmds+=(--cmd "clippy=cargo clippy --locked --profile {CI_CARGO_PROFILE} ${{CLIPPY_SCOPE}} --all-targets -- -D warnings")'
LINT_WORKSPACE_HACK_CMD = "--cmd 'workspace-hack=python3 -m unittest scripts/ci/test_workspace_hack.py'"
FINGERPRINT_ENV = {"RUSTFLAGS": '"-C link-arg=-fuse-ld=mold"', "CARGO_INCREMENTAL": '"0"'}
FINGERPRINT_VAR_RE = re.compile(
    r"\b(RUSTFLAGS|CARGO_INCREMENTAL|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUSTFLAGS|RUSTUP_TOOLCHAIN"
    r"|CARGO_PROFILE_[A-Z0-9_]+)\s*[:=]"
)
RUSTC_GUARD_MESSAGE = "test jobs must not compile Rust: run tests from the shared `build` archive (#934)"

# run-job / build-archive report artifacts. Producer (ci.yml upload) and consumer
# (`measure --reports`) share these names so every attempt keeps its own JUnit, timing and CPU
# report; REPORT_RETENTION_DAYS keeps earlier attempts downloadable after reruns.
REPORT_ARTIFACT = "test-report"
REPORT_ARTIFACT_YML = REPORT_ARTIFACT + "-${{ github.run_attempt }}-${{ matrix.job }}"
BUILD_REPORT_ARTIFACT_YML = "build-report-${{ github.run_attempt }}"
REPORT_RETENTION_DAYS = 30

# Tests owned by the metrics unit instead of the bench package's fast run.
# Partition invariant (checked by `verify_partitions` and `sync_nextest_filters.sh --check`):
#   fast runs use `-E "(default() - (<METRICS_TEST_FILTER>)) & (<packages>)"`, the metrics unit
#   runs `-E "default() & (<METRICS_TEST_FILTER>)"` under profile.fast, and durability runs
#   `-E "default() & (<packages>)"` under profile.durability (`all() - profile.fast`), each over
#   a disjoint package set (or the disjoint `count:k/N` shards of one package) whose union is
#   the workspace. Hence the union of all test jobs equals the unsharded run.
METRICS_PACKAGE = "bench"
METRICS_BINARY = "ci_metrics"
METRICS_TEST_FILTER = f"package({METRICS_PACKAGE}) & binary({METRICS_BINARY})"

# The deployment manifest owns MSA binaries; the bench target is metrics-only.
HOTPATH_BINARY = "gamja-ci-metrics"
STAGED_BINARIES = (*affected.REQUIRED_BINARIES, HOTPATH_BINARY)

# The CLI's sibling executables come from the exact test-only spawn-edge table.
# Fixed units share the selected staged binaries in CI_BINS_DIR, not the full MSA.
ARCHIVE_INCLUDES: dict[str, tuple[str, ...]] = {
    **{
        package: tuple(f"{CI_CARGO_PROFILE}/{binary}" for binary in binaries)
        for package, binaries in affected.SPAWN_BINARIES.items()
    },
    DEPLOY_UNIT: (CI_BINS_DIR.removeprefix("target/"),),
    METRICS_UNIT: (CI_BINS_DIR.removeprefix("target/"),),
}


def staged_binaries(scope: dict[str, Any]) -> tuple[str, ...]:
    selected = set(scope["deploy_binaries"]) | set(scope["metrics_binaries"])
    if scope["metrics_hotpath"]:
        selected.add(HOTPATH_BINARY)
    return tuple(sorted(selected))


RUNTIME_FILES: dict[str, tuple[str, ...]] = {"dashboard": UI_DIST_DIRS}


def report_artifact_name(attempt: int | str, job: int | str) -> str:
    return f"{REPORT_ARTIFACT}-{attempt}-{job}"


def shard_artifact_name(job: int) -> str:
    return f"{ARCHIVE_ARTIFACT}-{job}"


def shard_stage_dir(job: int) -> str:
    """Workspace-relative overlay of test (job): uploading it as the artifact root and
    downloading into the workspace restores every file at its workspace-relative path."""
    return f"{SHARD_STAGE_DIR}/test-{job}"


def runner_cpus() -> int:
    """CPUs this process may run on (cgroup/affinity aware), used for nextest and Cargo jobs."""
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except AttributeError:  # macOS
        return max(1, os.cpu_count() or 1)


def fast_filter_expr() -> str:
    return f"default() - ({METRICS_TEST_FILTER})"


def metrics_filter_expr() -> str:
    return f"default() & ({METRICS_TEST_FILTER})"


def package_filter_expr(packages: list[str]) -> str:
    """Exact-name package filterset (archive runs cannot take `-p`)."""
    if not packages:
        raise ValueError("package filter needs at least one package")
    return " | ".join(f"package(={p})" for p in sorted(packages))


def profile_expr(profile: str, packages: list[str]) -> str:
    """The `-E` filterset one test job passes for `packages` under `profile`."""
    pkgs = package_filter_expr(packages)
    if profile == "fast":
        return f"({fast_filter_expr()}) & ({pkgs})"
    return f"default() & ({pkgs})"


def archive_reuse_args(workspace: pathlib.Path) -> list[str]:
    """nextest reuse-build arguments for the archive extracted in place into `workspace`.

    The archive is extracted at the same absolute workspace path the `build` job compiled in, so
    compile-time paths (`CARGO_MANIFEST_DIR`, `CARGO_BIN_EXE_*`) stay valid.
    """
    meta = workspace / "target" / "nextest"
    return [
        "--cargo-metadata", str(meta / "cargo-metadata.json"),
        "--binaries-metadata", str(meta / "binaries-metadata.json"),
        "--workspace-remap", str(workspace),
        "--target-dir-remap", str(workspace / "target"),
    ]


def rustc_guard_env(base: dict[str, str], guard_dir: pathlib.Path) -> dict[str, str]:
    """Environment that fails any Rust compilation: `RUSTC` points at a sentinel that exits 1.

    Every run-job phase inherits it, so a `cargo build`/`cargo test` (or any cargo step that
    needs rustc) inside a test job fails the job instead of silently recompiling.
    """
    guard_dir.mkdir(parents=True, exist_ok=True)
    guard = guard_dir / "rustc"
    assert "'" not in RUSTC_GUARD_MESSAGE
    guard.write_text(
        f"#!/bin/sh\nprintf '::error::%s (rustc %s)\\n' '{RUSTC_GUARD_MESSAGE}' \"$*\" >&2\nexit 1\n",
        encoding="utf-8",
    )
    guard.chmod(0o755)
    env = {k: v for k, v in base.items() if k not in ("RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER")}
    env.update({"RUSTC": str(guard), "CARGO_BUILD_RUSTC": str(guard)})
    return env


# --------------------------------------------------------------------------- workspace


def workspace_metadata(repo_root: pathlib.Path = REPO_ROOT) -> dict[str, Any]:
    out = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=repo_root, text=True
    )
    return json.loads(out)


def workspace_packages(repo_root: pathlib.Path = REPO_ROOT) -> set[str]:
    return {
        pkg["name"] for pkg in workspace_metadata(repo_root)["packages"]
    } - {affected.WORKSPACE_HACK_PACKAGE}


def validate_staged_binary_targets(metadata: dict[str, Any]) -> list[str]:
    owners = {
        target["name"]: pkg
        for pkg in metadata["packages"]
        for target in pkg["targets"]
        if "bin" in target["kind"]
    }
    errors = []
    for binary in STAGED_BINARIES:
        owner = owners.get(binary)
        if owner is None:
            errors.append(f"staged binary {binary} has no Cargo binary target")
        else:
            expected = METRICS_PACKAGE if binary == HOTPATH_BINARY else affected.BINARY_PACKAGES[binary]
            if owner["name"] != expected:
                errors.append(f"staged binary {binary}: expected package {expected}, got {owner['name']}")
            if not any("test" in t["kind"] for t in owner["targets"]):
                errors.append(f"staged binary {binary}: package {owner['name']} needs an integration-test target")
    for consumer, binaries in affected.SPAWN_BINARIES.items():
        if consumer not in {pkg["name"] for pkg in metadata["packages"]}:
            errors.append(f"unknown spawning test package {consumer}")
        for binary in binaries:
            if binary not in affected.BINARY_PACKAGES:
                errors.append(f"spawn binary {binary} missing from deployment manifest")
    return errors


# --------------------------------------------------------------------------- LPT plan


def load_timings(path: pathlib.Path = TIMINGS_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def seed_packages(timings: dict[str, Any], packages: set[str]) -> list[str]:
    """Unmeasured Cargo members still run before the first timing refresh."""
    added = sorted(packages - timings["units"].keys())
    for pkg in added:
        timings["units"][pkg] = {"fast": 0.0, "durability": 0.0}
    return added


def scoped_timings(timings: dict[str, Any], scope: dict[str, Any]) -> dict[str, Any]:
    """Select only the units in the affected.py job output; never rederive scope."""
    packages = scope["test_packages"]
    fixed = scope["fixed_units"]
    timings = {**timings, "units": timings["units"].copy()}
    seed_packages(timings, set(packages))
    return {
        **timings,
        "units": {p: timings["units"][p] for p in packages},
        "fixed_units": {u: timings["fixed_units"][u] for u in fixed},
        "metrics_hotpath": scope["metrics_hotpath"],
        "staged": bool(staged_binaries(scope)),
    }


PROFILES = ("fast", "durability")


def unit_package(unit: str) -> str | None:
    """The package a unit tests (`pool`, or `contracts` for shard `contracts:1/2`)."""
    return None if unit in FIXED_UNITS else unit.split(":", 1)[0]


def unit_partition(unit: str) -> str | None:
    """The nextest `--partition` of a shard unit (`contracts:1/2` -> `count:1/2`)."""
    return f"count:{unit.split(':', 1)[1]}" if ":" in unit else None


def _invocation_cost(pkgs: list[str], shards: int, cpus: float, timings: dict[str, Any]) -> float:
    """Wall of one nextest invocation per profile over `pkgs` (each cut to one of `shards`
    partitions): its serial seconds spread over `cpus`, bounded below by its longest single test.
    Test jobs compile nothing, so there is no compile term."""
    total = 0.0
    for p in PROFILES:
        serial = sum(float(timings["units"][pkg][p]) for pkg in pkgs) / shards
        longest = max((float(timings["units"][pkg].get(f"{p}_max", 0.0)) for pkg in pkgs), default=0.0)
        total += max(serial / cpus, longest)
    return total


def _shard_cost(pkg: str, shards: int, timings: dict[str, Any]) -> float:
    """Test wall of one `count:k/shards` shard of `pkg` (or the whole package) on its own."""
    return _invocation_cost([pkg], shards, float(timings["runner_cpus"]), timings)


def split_count(pkg: str, timings: dict[str, Any]) -> int:
    """Smallest shard count that brings each shard under SPLIT_THRESHOLD_SECS, stopping where
    another shard no longer helps (one test dominates) or at one shard per job."""
    best = _shard_cost(pkg, 1, timings)
    for n in range(2, TEST_JOBS + 1):
        if best <= SPLIT_THRESHOLD_SECS:
            return n - 1
        cost = _shard_cost(pkg, n, timings)
        if cost >= best - 1e-9:
            return n - 1
        best = cost
    return TEST_JOBS


def plan_units(timings: dict[str, Any]) -> list[str]:
    units: list[str] = list(timings.get("fixed_units", {}))
    for pkg in timings["units"]:
        n = split_count(pkg, timings)
        units.extend([pkg] if n == 1 else [f"{pkg}:{k}/{n}" for k in range(1, n + 1)])
    return sorted(units)


def unit_cost(name: str, timings: dict[str, Any]) -> float:
    """Wall seconds of a unit run on its own (measured test execution only)."""
    fixed = timings.get("fixed_units", {})
    if name in fixed:
        return float(fixed[name])
    pkg = unit_package(name)
    assert pkg is not None
    shards = int(name.rsplit("/", 1)[1]) if ":" in name else 1
    return _shard_cost(pkg, shards, timings)


def job_archive_mib(units: list[str], timings: dict[str, Any]) -> float:
    """Compressed MiB of the shard archive `units` ship in: each archive content key once
    (`archive_content_keys`), sized by the measured `archive_mib` manifest (unmeasured keys 0)."""
    sizes = timings["archive_mib"]
    return sum(float(sizes.get(k, 0.0)) for k in archive_content_keys(
        units, metrics_hotpath=timings.get("metrics_hotpath", True), staged=timings.get("staged", True),
    ))


def job_exec(units: list[str], timings: dict[str, Any]) -> float:
    """Execution wall of a job, mirroring `cmd_run_job`: its whole packages share one nextest
    invocation per profile (`_invocation_cost`, so their longest tests overlap instead of adding
    up), each partition shard runs its own invocation after it, the deploy chain runs beside
    the tests holding one runner CPU, and the metrics tail runs alone afterwards."""
    cpus = float(timings["runner_cpus"])
    deploy = DEPLOY_UNIT in units
    test_cpus = max(cpus - 1, 1.0) if deploy else cpus
    whole = sorted(u for u in units if unit_package(u) is not None and unit_partition(u) is None)
    tests = _invocation_cost(whole, 1, test_cpus, timings)
    for shard in (u for u in units if unit_partition(u) is not None):
        tests += _invocation_cost([str(unit_package(shard))], int(shard.rsplit("/", 1)[1]), test_cpus, timings)
    deploy_secs = unit_cost(DEPLOY_UNIT, timings) if deploy else 0.0
    metrics_secs = unit_cost(METRICS_UNIT, timings) if METRICS_UNIT in units else 0.0
    return max(tests, deploy_secs) + metrics_secs


def job_load(units: list[str], timings: dict[str, Any]) -> float:
    """Job wall seconds: fixed setup + this job's own archive download and extraction (its shard
    archive MiB times the measured `archive_secs_per_mib`) + its units' execution (`job_exec`)."""
    return (
        float(timings["job_setup_secs"])
        + float(timings["archive_secs_per_mib"]) * job_archive_mib(units, timings)
        + job_exec(units, timings)
    )


def unit_weight(unit: str, timings: dict[str, Any]) -> float:
    """Wall seconds `unit` takes in an empty job: its execution plus downloading and extracting
    its own archive content (the LPT placement order)."""
    return job_load([unit], timings) - job_load([], timings)


def _exclusive_group(unit: str) -> str | None:
    """Shards of one package never share a job."""
    return f"shards:{unit_package(unit)}" if ":" in unit else None


def _fits(job: list[str], unit: str) -> bool:
    group = _exclusive_group(unit)
    return group is None or all(_exclusive_group(u) != group for u in job)


def _spread(loads: list[float]) -> float:
    return (max(loads) - min(loads)) / max(loads) if loads and max(loads) > 0 else 0.0


def plan_test_jobs(timings: dict[str, Any]) -> dict[str, Any]:
    """Pack units into `jobs` by longest-processing-time, then refine with single moves/swaps.

    Loads are whole job walls (`job_load`): a unit weighs its execution plus the archive bytes
    it adds to its job's shard download and extraction. Every unit is placed heaviest-first
    (`unit_weight`) on the job whose resulting load is smallest, never next to a sibling shard;
    a deterministic local search then moves or swaps single units out of the heaviest / into the
    lightest job while the max-min spread shrinks.
    """
    jobs = TEST_JOBS
    units = plan_units(timings)
    assignments: list[list[str]] = [[] for _ in range(jobs)]
    for unit in sorted(units, key=lambda u: (-unit_weight(u, timings), u)):
        best = min(
            (j for j in range(jobs) if _fits(assignments[j], unit)),
            key=lambda j: (job_load(assignments[j] + [unit], timings), j),
        )
        assignments[best].append(unit)

    def spread_abs(a: list[list[str]]) -> float:
        loads = [job_load(x, timings) for x in a]
        return max(loads) - min(loads)

    for _ in range(1000):
        current = spread_abs(assignments)
        loads = [job_load(x, timings) for x in assignments]
        hi = loads.index(max(loads))
        lo = loads.index(min(loads))
        best_cand: list[list[str]] | None = None
        best_val = current - 1e-6
        pairs = [(hi, j) for j in range(jobs) if j != hi] + [(i, lo) for i in range(jobs) if i not in (lo, hi)]
        for i, j in pairs:
            for u in sorted(assignments[i]):
                cand = [list(x) for x in assignments]
                cand[i].remove(u)
                if _fits(cand[j], u):
                    cand[j].append(u)
                    val = spread_abs(cand)
                    if val < best_val:
                        best_cand, best_val = cand, val
                for v in sorted(assignments[j]):
                    cand = [list(x) for x in assignments]
                    cand[i].remove(u)
                    cand[j].remove(v)
                    if not (_fits(cand[i], v) and _fits(cand[j], u)):
                        continue
                    cand[i].append(v)
                    cand[j].append(u)
                    val = spread_abs(cand)
                    if val < best_val:
                        best_cand, best_val = cand, val
        if best_cand is None:
            break
        assignments = best_cand

    assignments = sorted((sorted(a) for a in assignments), key=lambda a: (-job_load(a, timings), a))
    loads = [round(job_load(a, timings), 1) for a in assignments]
    return {
        "jobs": jobs,
        "assignments": assignments,
        "loads_secs": loads,
        "spread": round(_spread(loads), 4),
    }


def verify_partitions(
    plan: dict[str, Any],
    packages: set[str],
    timings: dict[str, Any],
    max_spread: float = MAX_SPREAD,
    *, fixed_units: set[str] | None = None,
) -> list[str]:
    """Prove that the test jobs together run exactly the unsharded workspace test set.

    Every job runs its packages (`-E ... & package(=<pkg>) | ...`, see `package_filter_expr`)
    from the archive under profile.fast (minus the metrics filter) and profile.durability, and
    each shard runs `package(=<pkg>) --partition count:k/N` under the same profiles. The union equals `--workspace` iff every package is covered by exactly
    one whole unit or by exactly the shards 1..N of one N (nextest assigns every listed test to
    exactly one `count:k/N`; run-job re-proves that on the built list), and the metrics
    complement runs exactly once in the metrics unit.
    """
    errors: list[str] = []
    missing_timing = sorted(packages - set(timings["units"]))
    if missing_timing:
        errors.append(
            "timing manifest lacks packages (run `python3 scripts/ci/pipeline.py seed-timings`): "
            + ", ".join(missing_timing)
        )
    unknown = sorted(set(timings["units"]) - packages)
    if unknown:
        errors.append(f"timing manifest has packages not in workspace: {', '.join(unknown)}")
    if len(plan["assignments"]) != TEST_JOBS:
        errors.append(f"plan has {len(plan['assignments'])} test jobs, expected {TEST_JOBS}")
    owner: dict[str, int] = {}
    covers: dict[str, list[str]] = {}
    for idx, units in enumerate(plan["assignments"], start=1):
        for u in units:
            if u in owner:
                errors.append(f"unit `{u}` packed into both test ({owner[u]}) and test ({idx})")
            owner[u] = idx
            pkg = unit_package(u)
            if pkg is not None:
                covers.setdefault(pkg, []).append(u)
        groups = [g for g in (_exclusive_group(u) for u in units) if g is not None]
        for g in sorted({g for g in groups if groups.count(g) > 1}):
            errors.append(f"test ({idx}) holds more than one `{g}` unit")
    for pkg in sorted(packages):
        got = sorted(covers.get(pkg, []))
        if got == [pkg]:
            continue
        n = int(got[0].rsplit("/", 1)[1]) if got and ":" in got[0] else 0
        if not got:
            errors.append(f"package `{pkg}` not packed into any test job")
        elif n < 2 or got != sorted(f"{pkg}:{k}/{n}" for k in range(1, n + 1)):
            errors.append(f"package `{pkg}` is not covered exactly once (units {got})")
    expected_fixed = set(FIXED_UNITS) if fixed_units is None else fixed_units
    uncovered = sorted(expected_fixed - set(owner))
    extra = sorted((set(covers) - packages) | ((set(owner) & set(FIXED_UNITS)) - expected_fixed))
    if extra:
        errors.append(f"out-of-scope units packed into test jobs: {', '.join(extra)}")
    if uncovered:
        errors.append(f"fixed units not packed into any test job: {', '.join(uncovered)}")
    if plan["spread"] > max_spread:
        errors.append(
            f"LPT spread {plan['spread']:.1%} exceeds {max_spread:.0%} (loads {plan['loads_secs']})"
        )
    if fast_filter_expr() != f"default() - ({METRICS_TEST_FILTER})" or metrics_filter_expr() != (
        f"default() & ({METRICS_TEST_FILTER})"
    ):
        errors.append("fast and metrics filters are not exact complements")
    return errors


# --------------------------------------------------------------------------- shard archives


def unit_archive_key(unit: str) -> str:
    """Which binaries a unit runs: its package's (whole or `count:k/N` shard), the metrics
    binary (METRICS_UNIT) or none of them (DEPLOY_UNIT, which reads CI_BINS_DIR only)."""
    return unit if unit in FIXED_UNITS else str(unit_package(unit))


def binary_archive_key(binary_id: str, binary_name: str) -> str:
    """The archive key of one nextest test binary (`<package>[::<target>]`): METRICS_TEST_FILTER
    binaries belong to the metrics unit, every other binary to its package."""
    package = binary_id.split("::", 1)[0]
    return METRICS_UNIT if (package, binary_name) == (METRICS_PACKAGE, METRICS_BINARY) else package


def archive_filterset(units: list[str], *, metrics_hotpath: bool = True) -> str:
    """The nextest `archive -E` filterset of one test job: exactly the binaries its units run.

    Package units take their package minus the metrics binary (fast runs exclude it and
    durability never selects it, `validate_metrics_partition`); the metrics unit takes only the
    metrics binary. A job that runs no test binary archives none.
    """
    packages = sorted({unit_archive_key(u) for u in units} - set(FIXED_UNITS))
    parts: list[str] = []
    if packages:
        parts.append(f"({package_filter_expr(packages)}) - ({METRICS_TEST_FILTER})")
    if METRICS_UNIT in units and metrics_hotpath:
        parts.append(f"({METRICS_TEST_FILTER})")
    return " | ".join(f"({p})" for p in parts) if parts else "none()"


def _shard_extras(units: list[str], table: dict[str, tuple[str, ...]]) -> list[str]:
    keys = {unit_archive_key(u) for u in units}
    return sorted({path for key in keys for path in table.get(key, ())})


def archive_content_keys(units: list[str], *, metrics_hotpath: bool = True, staged: bool = True) -> list[str]:
    """What a job's shard archive holds, as `archive_mib` manifest keys: the binaries of each
    archive key its units run (a split package's once per shard) and each ARCHIVE_INCLUDES path
    once (`include:<path>`), even when several of its units need it."""
    keys = {unit_archive_key(u) for u in units} - {DEPLOY_UNIT}
    if not metrics_hotpath:
        keys.discard(METRICS_UNIT)
    return sorted(keys) + [INCLUDE_KEY_PREFIX + p for p in shard_archive_spec(
        units, metrics_hotpath=metrics_hotpath, staged=staged,
    )["includes"]]


def content_key_sizes(binaries: dict[str, Any], target_dir: pathlib.Path, size: Callable[[pathlib.Path], int]) -> dict[str, int]:
    """Uncompressed bytes per archive content key of one build.

    `binaries` is the `nextest list --list-type binaries-only` JSON (the archive's
    `binaries-metadata.json`): test binaries count for `binary_archive_key`, non-test binaries
    for their package; each ARCHIVE_INCLUDES path counts for `include:<path>`. `size` measures
    a file or directory (`path_bytes` on the build host)."""
    sizes: dict[str, int] = {}
    package_of: dict[str, str] = {}
    for binary_id, meta in binaries["rust-binaries"].items():
        key = binary_archive_key(binary_id, meta["binary-name"])
        package_of[meta["package-id"]] = binary_id.split("::", 1)[0]
        sizes[key] = sizes.get(key, 0) + size(pathlib.Path(meta["binary-path"]))
    for package_id, bins in binaries.get("rust-build-meta", {}).get("non-test-binaries", {}).items():
        package = package_of.get(package_id)
        if package is not None:
            sizes[package] = sizes.get(package, 0) + sum(size(target_dir / b["path"]) for b in bins)
    for path in sorted({p for paths in ARCHIVE_INCLUDES.values() for p in paths}):
        sizes[INCLUDE_KEY_PREFIX + path] = size(target_dir / path)
    return sizes


def path_bytes(path: pathlib.Path) -> int:
    if path.is_dir():
        return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
    return path.stat().st_size if path.is_file() else 0


def shard_content_bytes(units: list[str], compressed: int, sizes: dict[str, int], *, metrics_hotpath: bool = True, staged: bool = True) -> dict[str, int]:
    """Attribute one shard archive's compressed bytes to its content keys by uncompressed share
    (files nextest adds beyond the keyed ones, e.g. build-script outputs, spread with it)."""
    keys = archive_content_keys(units, metrics_hotpath=metrics_hotpath, staged=staged)
    total = sum(sizes.get(k, 0) for k in keys)
    if total <= 0:
        return {k: 0 for k in keys}
    return {k: round(compressed * sizes.get(k, 0) / total) for k in keys}


def shard_archive_spec(units: list[str], *, metrics_hotpath: bool = True, staged: bool = True) -> dict[str, Any]:
    """Everything one test job's shard carries, derived from its plan units only."""
    includes = _shard_extras(units, ARCHIVE_INCLUDES)
    if not staged and CI_BINS_DIR.removeprefix("target/") in includes:
        includes.remove(CI_BINS_DIR.removeprefix("target/"))
    return {
        "filterset": archive_filterset(units, metrics_hotpath=metrics_hotpath),
        "includes": includes,
        "runtime_files": _shard_extras(units, RUNTIME_FILES),
    }


def archive_tool_config(includes: list[str]) -> str:
    """nextest tool config (`--tool-config-file gamja-ci:<path>`) holding a shard's includes."""
    rows = "".join(f'  {{ path = "{p}", relative-to = "target", on-missing = "error" }},\n' for p in includes)
    return f"[profile.default]\narchive.include = [\n{rows}]\n"


def archive_owners(plan: dict[str, Any], *, metrics_hotpath: bool = True) -> dict[str, list[int]]:
    """Archive key -> the 1-based test jobs whose shard archive must hold its binaries: one job
    for a whole package or the metrics unit, the N distinct jobs of a `count:k/N` split."""
    owners: dict[str, list[int]] = {}
    excluded = {DEPLOY_UNIT} if metrics_hotpath else {DEPLOY_UNIT, METRICS_UNIT}
    for job, units in enumerate(plan["assignments"], start=1):
        for key in sorted({unit_archive_key(u) for u in units} - excluded):
            owners.setdefault(key, []).append(job)
    return owners


def archive_partition_errors(
    plan: dict[str, Any], built: dict[str, str], archived: list[set[str]],
    *, build_only: set[str] | frozenset[str] = frozenset(), metrics_hotpath: bool = True,
) -> list[str]:
    """Prove the shard archives partition the built test binaries along `plan`.

    `built` maps every compiled test binary id to its binary name (`nextest list --list-type
    binaries-only`); `archived[j-1]` is the binary ids in test (j)'s archive. Every binary must
    sit in exactly the archives of the jobs that run it (`archive_owners`): exactly one for a
    whole package or the metrics binary, each of the N jobs for a split package; no archive may
    hold a binary that was not built. Build-only spawn packages may be omitted, never archived.
    """
    errors: list[str] = []
    if len(archived) != len(plan["assignments"]):
        errors.append(f"{len(archived)} shard archives for {len(plan['assignments'])} test jobs")
    owners = archive_owners(plan, metrics_hotpath=metrics_hotpath)
    for binary_id in sorted(built):
        key = binary_archive_key(binary_id, built[binary_id])
        expected = owners.get(key, [])
        got = [j for j, ids in enumerate(archived, start=1) if binary_id in ids]
        if not expected and key not in build_only:
            errors.append(f"test binary `{binary_id}` ({key}) is run by no test job")
        elif got != expected:
            errors.append(f"test binary `{binary_id}` ({key}) archived in jobs {got}, plan runs it in {expected}")
    for job, ids in enumerate(archived, start=1):
        for binary_id in sorted(ids - set(built)):
            errors.append(f"test ({job}) archive holds `{binary_id}`, which the build did not produce")
    return errors


def validate_archive_config(nextest_toml_text: str) -> list[str]:
    """`archive.include` is per shard (ARCHIVE_INCLUDES via ARCHIVE_TOOL): a repo-level one would
    override every shard's tool config and ship the MSA binaries in both archives."""
    if re.search(r"^\s*archive\.include\s*=|^\s*\[profile\.[^\]]+\.archive\]", nextest_toml_text, re.MULTILINE):
        return [
            ".config/nextest.toml must not set `archive.include`: shard archives carry their own "
            "includes (`pipeline.py ARCHIVE_INCLUDES`)"
        ]
    return []


def validate_metrics_partition(nextest_toml_text: str, durability_filter_text: str) -> list[str]:
    errors: list[str] = []
    if METRICS_TEST_FILTER in durability_filter_text or "binary(ci_metrics)" in durability_filter_text:
        errors.append(
            f".config/nextest.durability.filter must not overlap METRICS_TEST_FILTER (`{METRICS_TEST_FILTER}`)"
        )
    if METRICS_TEST_FILTER in nextest_toml_text:
        errors.append(
            f".config/nextest.toml must not keep a dead override for `{METRICS_TEST_FILTER}` "
            "(owned exclusively by the metrics unit)"
        )
    return errors


# --------------------------------------------------------------------------- workflow topology


def job_blocks(ci_yml_text: str) -> dict[str, str]:
    """Split the top-level `jobs:` mapping of a workflow into `{job_id: block_text}`."""
    lines = ci_yml_text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if re.match(r"^jobs:\s*$", line))
    except StopIteration:
        return {}
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines[start + 1 :]:
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            current = m.group(1)
            blocks[current] = []
            continue
        if current is not None:
            blocks[current].append(line)
    return {k: "\n".join(v) for k, v in blocks.items()}


def expanded_job_counts(ci_yml_text: str) -> dict[str, int]:
    """Count the checks each job contributes on a PR run (matrix values expand, reusable nest)."""
    counts: dict[str, int] = {}
    for job_id, block in job_blocks(ci_yml_text).items():
        n = 1
        matrix = re.search(r"^      matrix:\s*\n((?:        .*\n?)+)", block + "\n", re.MULTILINE)
        if matrix:
            n = TEST_JOBS if TEST_MATRIX in matrix.group(1) else 1
            for values in re.findall(r"^        [A-Za-z0-9_-]+:\s*\[([^\]]*)\]\s*$", matrix.group(1), re.MULTILINE):
                n *= max(1, len([v for v in values.split(",") if v.strip()]))
        if re.search(r"^    uses:\s*", block, re.MULTILINE):
            n = -1  # reusable workflow: nested job count unknown here, rejected below
        counts[job_id] = n
    return counts


def _action_steps(ci_yml_text: str, action: str) -> list[tuple[int, dict[str, str]]]:
    """(line number, {with-key: value}) of every step that `uses: <action>@...`."""
    lines = ci_yml_text.splitlines()
    steps: list[tuple[int, dict[str, str]]] = []
    for idx, line in enumerate(lines):
        if not re.match(rf"^\s*(?:- )?uses:\s*{re.escape(action)}@", line):
            continue
        fields: dict[str, str] = {}
        for tail in lines[idx + 1 : idx + 14]:
            if re.match(r"^\s*- ", tail):
                break
            m = re.match(r"^\s+([a-z-]+):\s*(.*?)\s*$", tail)
            if m and m.group(1) != "with":
                fields.setdefault(m.group(1), m.group(2))
        steps.append((idx + 1, fields))
    return steps


def _block_lines(blocks: dict[str, str], ci_yml_text: str) -> dict[int, str]:
    """Map each 1-based line number of the `jobs:` mapping to its job id."""
    owner: dict[int, str] = {}
    lines = ci_yml_text.splitlines()
    current: str | None = None
    for idx, line in enumerate(lines, start=1):
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m and m.group(1) in blocks:
            current = m.group(1)
        if current is not None:
            owner[idx] = current
    return owner


def workflow_env(ci_yml_text: str) -> dict[str, str]:
    """The top-level `env:` mapping of a workflow as raw `{key: value}` strings."""
    env: dict[str, str] = {}
    inside = False
    for line in ci_yml_text.splitlines():
        if re.match(r"^env:\s*$", line):
            inside = True
            continue
        if inside:
            if line and not line.startswith(" ") and not line.startswith("#"):
                break
            m = re.match(r"^  ([A-Za-z0-9_]+):\s*(.*?)\s*$", line)
            if m:
                env[m.group(1)] = m.group(2)
    return env


def workflow_steps(ci_yml_text: str) -> list[tuple[int, str]]:
    """(1-based line, full text) of every job step (`      - ` items) in the `jobs:` mapping."""
    lines = ci_yml_text.splitlines()
    steps: list[tuple[int, list[str]]] = []
    current: list[str] | None = None
    for idx, line in enumerate(lines, start=1):
        if re.match(r"^      - ", line):
            current = [line]
            steps.append((idx, current))
        elif line.strip() and not line.startswith("       "):
            current = None
        elif current is not None:
            current.append(line)
    return [(n, "\n".join(body)) for n, body in steps]


def compiler_cache_keys(
    job: str, runner_os: str, runner_arch: str, fingerprint: str, sha: str, base_sha: str = "",
) -> tuple[str, str]:
    """Exact main revision first, then only snapshots with the same compile fingerprint.

    A PR's exact key names its main base, not the synthetic merge commit. Only the workflow's
    CI_CACHE_WRITE authority can save a snapshot; this helper never grants write permission.
    """
    if job not in COMPILE_JOBS or not all(re.fullmatch(r"[A-Za-z0-9]+", v) for v in (runner_os, runner_arch)):
        raise ValueError("invalid compiler cache runner or job")
    revision = base_sha or sha
    if not re.fullmatch(r"[a-f0-9]{64}", fingerprint) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("compiler cache requires a fingerprint and full commit SHA")
    prefix = f"sccache-{job}-{runner_os}-{runner_arch}-{fingerprint}-"
    return prefix + revision, prefix


def format_compiler_cache_summary(
    primary_key: str, matched_key: str, cache_hit: str
) -> str:
    """Summarize which compiler cache key was restored and whether it was exact, fallback, or miss."""
    if cache_hit.strip().lower() == "true" and matched_key:
        return f"Compiler cache restore: **exact** (`{matched_key}`)"
    if matched_key:
        return (
            f"Compiler cache restore: **fallback** (`{matched_key}`; "
            f"exact key `{primary_key}` not yet cached)"
        )
    return f"Compiler cache restore: **miss** (no snapshot for `{primary_key}`)"


def cmd_compiler_cache_summary(_args: argparse.Namespace) -> int:
    line = format_compiler_cache_summary(
        os.environ.get("CI_CACHE_PRIMARY_KEY", ""),
        os.environ.get("CI_CACHE_MATCHED_KEY", ""),
        os.environ.get("CI_CACHE_HIT", ""),
    )
    print(line)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as out:
            out.write(line + "\n\n")
    return 0


def cmd_compiler_cache_key(_args: argparse.Namespace) -> int:
    key, prefix = compiler_cache_keys(
        os.environ["GITHUB_JOB"], os.environ["RUNNER_OS"], os.environ["RUNNER_ARCH"],
        os.environ["CI_CACHE_FINGERPRINT"], os.environ["GITHUB_SHA"], os.environ.get("CI_CACHE_BASE_SHA", ""),
    )
    print(f"Compiler cache restore order: exact={key}, prefix={prefix}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"key={key}\nrestore_prefix={prefix}\n")
    return 0


def cmd_install_mold(_args: argparse.Namespace) -> int:
    """Cache only the pinned release archive and always verify it before fresh extraction."""
    runner_temp = pathlib.Path(os.environ["RUNNER_TEMP"])
    archive = runner_temp / MOLD_ARCHIVE
    if not archive.is_file():
        subprocess.run([
            "curl", "-fsSL",
            f"https://github.com/rui314/mold/releases/download/v{MOLD_VERSION}/{MOLD_ARCHIVE}",
            "-o", str(archive),
        ], check=True)

    # The cache is a transport, not a trust root. The digest pin applies equally to a
    # restored archive and a fresh download; do not extract or execute anything on mismatch.
    with archive.open("rb") as source:
        actual = hashlib.file_digest(source, "sha256").hexdigest()
    if actual != MOLD_SHA256:
        raise SystemExit(f"mold v{MOLD_VERSION} archive checksum mismatch: {actual}")

    # The install directory is never cached. Refuse preexisting contents, and keep
    # the linker PATH stable across compiling jobs and CI runs.
    mold_dir = runner_temp / MOLD_RELEASE
    mold_dir.mkdir()
    subprocess.run([
        "tar", "-xzf", str(archive), "--strip-components=1", "-C", str(mold_dir),
        f"{MOLD_RELEASE}/bin",
    ], check=True)
    subprocess.run([str(mold_dir / "bin/mold"), "--version"], check=True)
    with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as out:
        out.write(f"{mold_dir / 'bin'}\n")
    return 0


def validate_compiler_cache(ci_yml_text: str) -> list[str]:
    """(a) only `main` pushes write caches; (b) compiling jobs share one compile fingerprint."""
    errors: list[str] = []
    env = workflow_env(ci_yml_text)
    if env.get(CACHE_WRITE_ENV) != CACHE_WRITE_EXPR:
        errors.append(f"ci.yml workflow `env` must define `{CACHE_WRITE_ENV}: {CACHE_WRITE_EXPR}`")
    jobs_text = ci_yml_text[ci_yml_text.find("\njobs:") :]
    if re.search(rf"\b{CACHE_WRITE_ENV}\s*:", jobs_text) or jobs_text.count("refs/heads/main"):
        errors.append(
            f"ci.yml jobs must consume `{CACHE_WRITE_ENV}` instead of redefining it or testing `refs/heads/main`"
        )
    for token in BANNED_CACHE_WRITERS:
        if token in ci_yml_text:
            errors.append(f"ci.yml must not use `{token}`: it writes compiler caches from every event")
    for line, step in workflow_steps(ci_yml_text):
        if re.search(r"uses:\s*actions/cache/save@", step):
            guard = re.search(r"^\s+if:\s*(.*)$", step, re.MULTILINE)
            if not guard or CACHE_WRITE_GUARD not in guard.group(1):
                errors.append(f"ci.yml line {line}: actions/cache/save must be gated on `{CACHE_WRITE_GUARD}`")
        elif re.search(r"uses:\s*actions/cache@", step):
            body = step.split("with:", 1)[-1]
            if any(marker in body.lower() for marker in COMPILER_CACHE_MARKERS):
                errors.append(
                    f"ci.yml line {line}: compiler output must be cached via actions/cache/restore plus a "
                    f"`{CACHE_WRITE_GUARD}`-gated actions/cache/save, not a combined actions/cache step"
                )

    for var, value in FINGERPRINT_ENV.items():
        if env.get(var) != value:
            errors.append(f"ci.yml workflow `env` must set the compile fingerprint `{var}: {value}`")
    for m in FINGERPRINT_VAR_RE.finditer(jobs_text):
        errors.append(
            f"ci.yml jobs must not set `{m.group(1)}`: the compile fingerprint lives only in the "
            "workflow `env` (debug info in Cargo.toml profiles)"
        )
    blocks = job_blocks(ci_yml_text)
    if re.search(r"\blld\b", ci_yml_text):
        errors.append("ci.yml must use mold, never lld")
    lint = blocks.get("lint", "")
    if (f"COMPILER_CACHE_FINGERPRINT: {CACHE_FINGERPRINT_EXPR}" not in lint
            or "compiler_cache_fingerprint: ${{ steps.scope.outputs.compiler_cache_fingerprint }}" not in lint
            or "compiler_cache_fingerprint=%s" not in lint):
        errors.append("ci.yml lint must compute and export the shared compiler cache fingerprint")
    for job_id in COMPILE_JOBS:
        block = blocks.get(job_id, "")
        steps = [step for _, step in workflow_steps(block)]
        source = "steps.scope" if job_id == "lint" else "needs.lint"
        keys = [step for step in steps if "id: compiler-cache-key" in step]
        if len(keys) != 1 or not all(token in keys[0] for token in (
            CACHE_KEY_STEP, "CI_CACHE_FINGERPRINT: ${{ " + source + ".outputs.compiler_cache_fingerprint }}",
            "CI_CACHE_BASE_SHA: ${{ github.event.pull_request.base.sha }}",
        )):
            errors.append(f"ci.yml compiling job `{job_id}` must derive and log its main compiler cache keys")
        restores = [step for step in steps if "id: sccache-cache" in step]
        if len(restores) != 1 or "actions/cache/restore@" not in restores[0] or not all(
            re.search(rf"^\s+{re.escape(name)}: {re.escape(value)}\s*$", restores[0], re.MULTILINE)
            for name, value in (("key", CACHE_KEY_OUTPUT), ("restore-keys", CACHE_PREFIX_OUTPUT))
        ):
            errors.append(f"ci.yml compiling job `{job_id}` must restore only its exact key and fingerprint prefix")
        saves = [step for step in steps if "actions/cache/save@" in step and "SCCACHE_DIR" in step]
        if len(saves) != 1 or not all(token in saves[0] for token in (
            "success()", CACHE_WRITE_GUARD, "steps.sccache-cache.outputs.cache-hit != 'true'",
            "key: ${{ steps.sccache-cache.outputs.cache-primary-key }}",
        )):
            errors.append(f"ci.yml compiling job `{job_id}` must save rolling main snapshots only on success")
        if any("apt-get" in step and "mold" in step for step in steps):
            errors.append(
                f"ci.yml compiling job `{job_id}` must install mold from a cached, pinned archive, not apt-get"
            )
        mold_caches = [step for step in steps if "id: mold-cache" in step and "actions/cache/restore@" in step]
        active = "        if: steps.scope.outputs.lint == 'true'" if job_id == "lint" else None
        if len(mold_caches) != 1 or not all(
            line is None or line in mold_caches[0].splitlines() for line in (
                active,
                f"          path: {MOLD_CACHE_PATH}",
                f"          key: {MOLD_CACHE_KEY}",
            )
        ) or "restore-keys:" in mold_caches[0]:
            errors.append(
                f"ci.yml compiling job `{job_id}` must cache only the pinned mold v{MOLD_VERSION} archive"
            )
        installs = [step for step in steps if MOLD_INSTALL_STEP in step]
        if (len(installs) != 1 or len(mold_caches) != 1
                or (active and active not in installs[0].splitlines())
                or (not active and "if:" in installs[0])
                or f"        run: {MOLD_INSTALL_STEP}" not in installs[0].splitlines()
                or "continue-on-error:" in installs[0]
                or steps.index(installs[0]) != steps.index(mold_caches[0]) + 1
                or any("cargo clippy" in step or "pipeline.py build-archive" in step
                       for step in steps[:steps.index(installs[0])])):
            errors.append(
                f"ci.yml compiling job `{job_id}` must verify and install mold after cache restore on hits and misses"
            )
        if not any(
            CACHE_SUMMARY_STEP in step
            and "CI_CACHE_PRIMARY_KEY: ${{ steps.sccache-cache.outputs.cache-primary-key }}" in step
            and "CI_CACHE_MATCHED_KEY: ${{ steps.sccache-cache.outputs.cache-matched-key }}" in step
            and "CI_CACHE_HIT: ${{ steps.sccache-cache.outputs.cache-hit }}" in step
            for step in steps
        ):
            errors.append(
                f"ci.yml compiling job `{job_id}` must report the restored compiler cache key in its summary"
            )
        if not re.search(r"^      RUSTC_WRAPPER:\s*sccache\s*$", blocks.get(job_id, ""), re.MULTILINE):
            errors.append(f"ci.yml compiling job `{job_id}` must set `RUSTC_WRAPPER: sccache`")
    toolchains = set(re.findall(r"uses:\s*dtolnay/rust-toolchain@(\S+)", ci_yml_text))
    if len(toolchains) != 1:
        errors.append(f"ci.yml must pin exactly one Rust toolchain, found {sorted(toolchains)}")
    if re.search(r"^\s+toolchain:", jobs_text, re.MULTILINE):
        errors.append("ci.yml must not override the pinned toolchain with a `toolchain:` input")
    return errors


def validate_workflow_ssot(ci_yml_text: str) -> list[str]:
    errors: list[str] = validate_compiler_cache(ci_yml_text)
    blocks = job_blocks(ci_yml_text)
    counts = expanded_job_counts(ci_yml_text)
    line_owner = _block_lines(blocks, ci_yml_text)

    if set(blocks) != set(PR_JOBS):
        errors.append(
            f"ci.yml jobs {sorted(blocks)} != the fixed six-check topology {sorted(PR_JOBS)}"
        )
    for job, block in blocks.items():
        if "    strategy:" in block and (job != "test" or
                block.partition("    strategy:")[2].partition("    steps:")[0].strip() !=
                f"fail-fast: false\n      matrix:\n        {TEST_MATRIX}"):
            errors.append(f"ci.yml unexpected matrix strategy in {job}")
    nested = sorted(j for j, n in counts.items() if n < 0)
    if nested:
        errors.append(f"ci.yml jobs must not call reusable workflows (nested checks): {', '.join(nested)}")
    total = sum(n for n in counts.values() if n > 0)
    if total != PR_JOB_CAP:
        errors.append(f"ci.yml expands to {total} checks on a PR run, cap is {PR_JOB_CAP}")

    for job_id, name in PR_JOBS.items():
        block = blocks.get(job_id, "")
        if name is not None and not re.search(rf"^    name:\s*{re.escape(name)}\s*$", block, re.MULTILINE):
            errors.append(f"ci.yml job `{job_id}` must keep check name `{name}`")

    # Shared build: scope comes from lint, compiled once and handed to every test job.
    build = blocks.get("build", "")
    if "scripts/ci/pipeline.py build-archive" not in build:
        errors.append("ci.yml `build` must run `scripts/ci/pipeline.py build-archive`")
    if not re.search(r"^    needs:\s*\[lint\]\s*$", build, re.MULTILINE):
        errors.append("ci.yml `build` must need [lint], the shared scope producer")
    for token in COMPILE_TOKENS:
        if token.startswith("cargo ") and token in build:
            errors.append(f"ci.yml `build` must compile only via build-archive (found `{token}`)")
    if "CI_SCOPE: ${{ needs.lint.outputs.scope }}" not in build or '--scope "$CI_SCOPE"' not in build:
        errors.append("ci.yml `build` must consume the shared affected scope output")

    test = blocks.get("test", "")
    if re.search(r"^    name:", test, re.MULTILINE):
        errors.append(f"ci.yml `test` must stay unnamed so its checks read `test (1)`..`test ({TEST_JOBS})`")
    if f"        {TEST_MATRIX}" not in test.splitlines():
        errors.append("ci.yml test matrix must run the active build plan")
    if "scripts/ci/pipeline.py run-job" not in test:
        errors.append("ci.yml `test` must run `scripts/ci/pipeline.py run-job`")
    baseline_step = test.find("- id: restore-metrics-baseline")
    run_step = test.find("scripts/ci/pipeline.py run-job")
    if not (0 <= baseline_step < run_step) or not all(token in test[baseline_step:run_step] for token in (
        "actions/cache/restore@", "steps.plan.outputs.has_metrics == 'true'",
        "github.event_name == 'pull_request'", "ci-metrics-baseline-",
    )):
        errors.append("ci.yml must restore the main metrics baseline before run-job on metrics PR shards")
    if '--metrics-baseline "$RUNNER_TEMP/metrics-baseline/metrics-baseline.json"' not in test:
        errors.append("ci.yml run-job must receive the restored metrics baseline path")

    if counts.get("test") != TEST_JOBS:
        errors.append(f"ci.yml `test` must expand to exactly {TEST_JOBS} checks")
    if not re.search(r"^    needs:\s*\[build\]\s*$", test, re.MULTILINE):
        errors.append("ci.yml `test` must need exactly `[build]` (its shard archive)")
    for token in COMPILE_TOKENS:
        if token in test:
            errors.append(f"ci.yml `test` must not compile Rust (found `{token}`)")

    downloads = _action_steps(ci_yml_text, "actions/download-artifact")
    if not any(f"- name: {DOWNLOAD_STEP}" in step and "uses: actions/download-artifact@" in step
               for _, step in workflow_steps(ci_yml_text)):
        errors.append(f"ci.yml `test` must download its shard in the step named `{DOWNLOAD_STEP}` (measure reads its span)")
    if (
        len(downloads) != 1
        or line_owner.get(downloads[0][0]) != "test"
        or downloads[0][1].get("name") != ARCHIVE_ARTIFACT_YML
        or downloads[0][1].get("path") != "${{ github.workspace }}"
    ):
        errors.append(
            f"ci.yml must download artifacts exactly once: `{ARCHIVE_ARTIFACT_YML}` into "
            "`${{ github.workspace }}` in `test` (each job fetches only its own shard)"
        )

    for token, why in (
        ("--retries", "retries weaken gates"),
        ("heavy-nightly", "the nightly soak runs off PRs in nightly.yml"),
    ):
        if token in ci_yml_text:
            errors.append(f"ci.yml must not contain `{token}`: {why}")
    if re.search(r"^\s+schedule:", ci_yml_text, re.MULTILINE):
        errors.append("ci.yml must not run on schedule (nightly soak lives in nightly.yml)")

    agg = blocks.get("test-and-deploy", "")
    if "    needs: [lint, build, web, test]\n    if: always()" not in agg or "actions/checkout" in agg:
        errors.append("ci.yml must always aggregate all direct results without checkout")
    if "toJSON(needs)" not in agg or "actual != expected" not in agg:
        errors.append("ci.yml gate must verify each planned result")
    if ("group: ci-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}\n"
            "  cancel-in-progress: true") not in ci_yml_text:
        errors.append("ci.yml must cancel superseded PR and main heads")
    if "git/ref/heads/main" not in ci_yml_text or '"$head" == "$GITHUB_SHA"' not in ci_yml_text:
        errors.append("ci.yml must verify the current main head before cache publication")
    for job in ("web", "build"):
        if f"    needs: [lint]\n    if: needs.lint.outputs.{job} == 'true'" not in blocks.get(job, ""):
            errors.append(f"ci.yml must gate {job} at job level on lint scope")
    lint = blocks.get("lint", "")
    for needle in (
        SCOPE_PR,
        SCOPE_FULL,
        "scope: ${{ steps.scope.outputs.scope }}",
        "lint: ${{ steps.scope.outputs.lint }}",
    ):
        if needle not in lint:
            errors.append(f"ci.yml `lint` must produce shared scope: `{needle}`")
    web = blocks.get("web", "")
    if "bash scripts/ci/console_binary_audit.sh --dist crates/dashboard/ui" not in web:
        errors.append("ci.yml `web` must run `bash scripts/ci/console_binary_audit.sh --dist crates/dashboard/ui`")
    if ci_yml_text.count("scripts/ci/affected.py ci-scope") != 2 or "git diff" in build or "git diff" in test:
        errors.append("ci.yml must compute affected scope once, in lint")
    fmt = "cargo fmt --all --check"
    if 'cargo fmt "${packages[@]}" --check' not in lint:
        errors.append("lint must format selected packages")
    if not (0 <= lint.find(SCOPE_FULL) < lint.find(fmt) < lint.find("bash scripts/ci/dag.sh")):
        errors.append("ci.yml lint must format active changes before the fan-out")
    for needle in (
        "scripts/ci/pipeline.py parallel",
        "CLIPPY_SCOPE: ${{ steps.scope.outputs.clippy_scope }}",
        "RUN_CONSOLE: ${{ steps.scope.outputs.console }}",
        "RUN_SMOKE: ${{ steps.scope.outputs.smoke }}",
        LINT_CLIPPY_CMD,
        "bash scripts/ci/dag.sh",
        "python3 scripts/ci/pipeline.py check-workflow",
        LINT_WORKSPACE_HACK_CMD,
        "bash scripts/ci/sync_nextest_filters.sh --check",
        "cargo audit",
        "cargo deny check advisories licenses bans sources",
        "cmds+=(--cmd 'console=bash scripts/ci/console_binary_audit.sh')",
        "cmds+=(--cmd 'smoke=bash scripts/ci/smoke_edge.sh')",
    ):
        if needle not in lint:
            errors.append(f"ci.yml `lint` must run `{needle}`")
    if "git diff" in lint or "steps.scope.outputs.active" in lint.partition("    steps:")[2]:
        errors.append("ci.yml lint fan-out must gate on steps.scope.outputs.lint")
    for token in ("cargo build", "cargo test", "cargo nextest list", "cargo nextest archive"):
        if token in lint:
            errors.append(f"ci.yml `lint` must not add an unscoped compile command: `{token}`")
    for job_id, block in blocks.items():
        if job_id not in (*COMPILE_JOBS, "test"):
            for token in COMPILE_TOKENS:
                if token.startswith("cargo ") and token in block:
                    errors.append(f"ci.yml `{job_id}` must not compile Rust (found `{token}`)")
    if lint.count("cargo clippy") != 1:
        errors.append("ci.yml `lint` must run exactly one clippy, scoped by `affected.py ci-scope`")
    # Compiled output is shared only through sccache (#976): a cached cargo target dir (the
    # former bookworm smoke target) re-links everything it holds and goes stale on every change.
    for line, step in workflow_steps(ci_yml_text):
        if re.search(r"uses:\s*actions/cache(?:/restore|/save)?@", step) and re.search(
            r"^\s+(?:path:\s*)?\S*\btarget/", step.split("with:", 1)[-1], re.MULTILINE
        ):
            errors.append(f"ci.yml line {line}: a cargo `target/` dir must not be cached; share compiler output via sccache")
    # No serial tail (#976): the console audit and Compose smoke run inside the one fan-out step.
    fanouts = [step for _, step in workflow_steps(f"jobs:\n  lint:\n{lint}") if "pipeline.py parallel" in step]
    # The regression suite (which also checks manifest drift) needs Cargo's fetched
    # graph. It belongs in the manifest fan-out, not a test archive job
    # or another serial step along the build critical path.
    fanout = fanouts[0] if len(fanouts) == 1 else ""
    command_array = re.search(r"^          dag_cmds=\(\n(.*?)^          \)$", fanout, re.MULTILINE | re.DOTALL)
    fetch = re.search(r"^          cargo fetch --locked$", fanout, re.MULTILINE)
    parallel = re.search(r'^          python3 scripts/ci/pipeline\.py parallel "\$\{cmds\[@\]\}"$', fanout, re.MULTILINE)
    if (not command_array or not fetch or not parallel
            or f"            {LINT_WORKSPACE_HACK_CMD}" not in command_array.group(1).splitlines()
            or 'if [[ "$RUN_DAG" == true ]]; then' not in fanout
            or 'cmds+=("${dag_cmds[@]}")' not in fanout
            or not fetch.end() < command_array.start() < command_array.end() < parallel.start()
            or "        if: steps.scope.outputs.lint == 'true'" not in fanout.splitlines()
            or "continue-on-error:" in fanout
            or lint.count("scripts/ci/test_workspace_hack.py") != 1):
        errors.append("ci.yml `lint` must run test_workspace_hack.py in the required parallel fan-out after cargo fetch")
    for script in ("console_binary_audit.sh", "smoke_edge.sh"):
        if lint.count(script) != 1 or not fanouts or script not in fanouts[0]:
            errors.append(f"ci.yml `lint` must run `{script}` exactly once, inside the `pipeline.py parallel` fan-out")

    uploads: dict[str, list[tuple[int, dict[str, str]]]] = {}
    for line, fields in _action_steps(ci_yml_text, "actions/upload-artifact"):
        uploads.setdefault(fields.get("name", ""), []).append((line, fields))
        if fields.get("overwrite") != "true":
            errors.append(f"ci.yml line {line}: upload-artifact must set `overwrite: true`")
        name = fields.get("name", "")
        if name.startswith(REPORT_ARTIFACT) and name != REPORT_ARTIFACT_YML:
            errors.append(
                f"ci.yml line {line}: run-job report artifact must be named "
                f"`{REPORT_ARTIFACT_YML}` (one per attempt, read by `measure`), got `{name}`"
            )
    shard_names = [shard_artifact_name(j) for j in range(1, TEST_JOBS + 1)]
    for name, owner_job in (
        (REPORT_ARTIFACT_YML, "test"),
        (BUILD_REPORT_ARTIFACT_YML, "build"),
        *((n, "build") for n in shard_names),
    ):
        found = uploads.get(name, [])
        if len(found) != 1 or line_owner.get(found[0][0]) != owner_job:
            errors.append(f"ci.yml `{owner_job}` must upload exactly one `{name}` artifact")
            continue
        if name in shard_names:
            continue
        retention = found[0][1].get("retention-days", "")
        if not retention.isdigit() or int(retention) < REPORT_RETENTION_DAYS:
            errors.append(
                f"ci.yml `{name}` must keep `retention-days: {REPORT_RETENTION_DAYS}` or more so "
                "earlier attempts stay downloadable after reruns"
            )
    stray = sorted(n for n in uploads if n.startswith(ARCHIVE_ARTIFACT) and n not in shard_names)
    if stray:
        errors.append(f"ci.yml must not upload a shared test archive ({', '.join(stray)}): one `{ARCHIVE_ARTIFACT}-<N>` per shard")
    for job, name in enumerate(shard_names, start=1):
        found = uploads.get(name, [])
        if len(found) != 1:
            continue
        fields = found[0][1]
        if fields.get("path") != shard_stage_dir(job):
            errors.append(f"ci.yml `{name}` upload must carry exactly `path: {shard_stage_dir(job)}` (the shard overlay)")
        if fields.get("compression-level") != "0":
            errors.append(
                f"ci.yml `{name}` upload must set `compression-level: 0` "
                "(the .tar.zst nextest archive is already compressed)"
            )
        if fields.get("if-no-files-found") != "error":
            errors.append(f"ci.yml `{name}` upload must set `if-no-files-found: error`")
    return errors


def _toml_section(toml_text: str, header: str) -> str:
    """Return the body of a `[header]` table up to the next `[...]` header."""
    pattern = re.compile(rf"^\[{re.escape(header)}\]\s*$", re.MULTILINE)
    m = pattern.search(toml_text)
    if not m:
        return ""
    rest = toml_text[m.end() :]
    nxt = re.search(r"^\[", rest, re.MULTILINE)
    return rest[: nxt.start()] if nxt else rest


def validate_ci_profile(cargo_toml_text: str) -> list[str]:
    """Host CI must use the debuginfo-free ci profile without changing local dev."""
    errors: list[str] = []
    ci = _toml_section(cargo_toml_text, f"profile.{CI_CARGO_PROFILE}")
    if not re.search(r'^\s*inherits\s*=\s*"dev"\s*(#.*)?$', ci, re.MULTILINE):
        errors.append('Cargo.toml `[profile.ci]` must set `inherits = "dev"`')
    if not re.search(r"^\s*debug\s*=\s*0\s*(#.*)?$", ci, re.MULTILINE):
        errors.append('Cargo.toml `[profile.ci]` must set `debug = 0`')
    dev = _toml_section(cargo_toml_text, "profile.dev")
    if not re.search(r'^\s*debug\s*=\s*"line-tables-only"\s*(#.*)?$', dev, re.MULTILINE):
        errors.append('Cargo.toml `[profile.dev]` must keep `debug = "line-tables-only"`')
    dev_deps = _toml_section(cargo_toml_text, 'profile.dev.package."*"')
    if not re.search(r"^\s*debug\s*=\s*false\s*(#.*)?$", dev_deps, re.MULTILINE):
        errors.append('Cargo.toml `[profile.dev.package."*"]` must keep `debug = false`')
    return errors


def validate_build_commands(pipeline_text: str, audit_text: str) -> list[str]:
    """Pin one compiling graph and require the archive phases to reject any compilation.

    Inspect the actual command AST rather than counting comments or wrapper invocations.
    """
    errors: list[str] = []
    functions = {n.name: n for n in ast.parse(pipeline_text).body if isinstance(n, ast.FunctionDef)}
    build = functions["cmd_build_archive"]
    calls = [
        n for n in ast.walk(build) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "phase" and isinstance(n.func.value, ast.Name) and n.func.value.id == "runner"
    ]
    modes: list[str] = []
    for call in calls:
        cmd = call.args[1]
        if not isinstance(cmd, ast.List) or len(cmd.elts) < 4:
            continue
        prefix = cmd.elts[:3]
        if not all(isinstance(n, ast.Constant) for n in prefix):
            continue
        if [n.value for n in prefix[:2]] != ["cargo", "nextest"]:
            continue
        mode = prefix[2].value
        modes.append(mode)
        if not (isinstance(cmd.elts[3], ast.Starred) and isinstance(cmd.elts[3].value, ast.Name)
                and cmd.elts[3].value.id == "graph"):
            errors.append("build-archive list and archive must use the same CI Cargo graph")
        if mode == "archive" and not any(
            kw.arg == "forbid_compile" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in call.keywords
        ):
            errors.append("build-archive must forbid compilation in every shard archive phase")
    if sorted(modes) != ["archive", "list"] or len(calls) != 2 or sum(
        isinstance(n, ast.Constant) and n.value == "cargo" for n in ast.walk(build)
    ) != 2:
        errors.append("build-archive must use exactly one compiling cargo nextest list and fresh shard archives")
    graph = next((n.value for n in ast.walk(build) if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == "graph" for t in n.targets)), None)
    if not isinstance(graph, ast.List) or not any(
        isinstance(a, ast.Constant) and a.value == "--cargo-profile"
        and isinstance(b, ast.Name) and b.id == "CI_CARGO_PROFILE"
        for a, b in zip(graph.elts, graph.elts[1:])
    ):
        errors.append("build-archive must compile with --cargo-profile CI_CARGO_PROFILE")
    archive_runner = functions["_run_prefixed"]
    if not any(isinstance(n, ast.Name) and n.id == "ARCHIVE_COMPILE_RE" for n in ast.walk(archive_runner)):
        errors.append("archive runner must reject Cargo Compiling output")
    if 'CI_PROFILE="$(python3 scripts/ci/pipeline.py ci-profile)"' not in audit_text or (
        'local path="${TARGET_DIR}/${CI_PROFILE}/${bin}"' not in audit_text
    ):
        errors.append("console_binary_audit.sh must read its target-profile directory from pipeline.py")
    for command in ("cargo clippy", "cargo build"):
        if f'{command} --locked --profile "${{CI_PROFILE}}"' not in audit_text:
            errors.append(f"console_binary_audit.sh must use the CI profile for {command}")
    return errors


def validate_smoke_isolation(ci_yml_text: str, smoke_edge_text: str) -> list[str]:
    """Ensure the containerized smoke build never mounts or writes into the live host Cargo registry."""
    errors: list[str] = []
    # Join backslash-continued lines in smoke_edge.sh so multi-line `docker run` commands are checked whole.
    joined = re.sub(r"\\\n\s*", " ", smoke_edge_text)
    docker_runs = [
        line.strip()
        for line in joined.splitlines()
        if re.search(r"\bdocker\s+run\b", line) and not line.lstrip().startswith("#")
    ]
    cargo_runs = [cmd for cmd in docker_runs if "cargo build" in cmd]
    if not cargo_runs:
        errors.append("smoke_edge.sh must invoke `docker run ... cargo build` for the containerized smoke build")
    for cmd in docker_runs:
        if re.search(r"(?:-v|--volume|--mount)\s+[^\s]*(?:\$\{?HOME\}?|~)/\.cargo", cmd):
            errors.append(
                "smoke_edge.sh must not mount host $HOME/.cargo into the smoke container "
                "(races with concurrent host cargo clippy / console audit)"
            )
        if re.search(r":/usr/local/cargo(?:/registry)?(?::|\s|\"|$)", cmd):
            errors.append(
                "smoke_edge.sh must mount an isolated CARGO_HOME at /cargo-home, not /usr/local/cargo/registry"
            )
    for cmd in cargo_runs:
        if re.search(r'(?:-e|--env)(?:\s+|=)["\']?RUSTFLAGS(?:\b|=)', cmd):
            errors.append("smoke_edge.sh must not inherit host RUSTFLAGS in its ci-smoke container")
        if not re.search(r"--user\b", cmd):
            errors.append("smoke_edge.sh `docker run ... cargo build` must pass `--user` (no root container writes)")
        if "-e CARGO_HOME=/cargo-home" not in cmd or ":/cargo-home" not in cmd:
            errors.append(
                "smoke_edge.sh `docker run ... cargo build` must bind-mount an isolated CARGO_HOME at /cargo-home"
            )

    lint = job_blocks(ci_yml_text).get("lint", "")
    fanouts = [step for _, step in workflow_steps(f"jobs:\n  lint:\n{lint}") if "pipeline.py parallel" in step]
    if fanouts:
        m = re.search(r"^\s+GAMJA_SMOKE_CARGO_HOME:\s*(.+?)\s*$", fanouts[0], re.MULTILINE)
        if not m:
            errors.append("ci.yml `lint` fan-out step must set `GAMJA_SMOKE_CARGO_HOME` to an isolated path")
        elif re.search(r"(?:\$\{?HOME\}?|~)/\.cargo", m.group(1)):
            errors.append("ci.yml `GAMJA_SMOKE_CARGO_HOME` must not point inside `$HOME/.cargo`")
    if re.search(r"chown[^\n]*\.cargo/registry", ci_yml_text):
        errors.append(
            "ci.yml must not `chown` `$HOME/.cargo/registry` (the smoke container must never touch host Cargo registry)"
        )
    return errors


def cmd_check_workflow(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    metadata = workspace_metadata(repo_root)
    packages = {pkg["name"] for pkg in metadata["packages"]} - {affected.WORKSPACE_HACK_PACKAGE}
    timings = load_timings(repo_root / "scripts" / "ci" / "timings.json")
    seed_packages(timings, packages)
    plan = plan_test_jobs(timings)
    errors: list[str] = []
    errors.extend(validate_staged_binary_targets(metadata))
    errors.extend(verify_partitions(plan, packages, timings))
    nextest_toml = (repo_root / ".config/nextest.toml").read_text(encoding="utf-8")
    errors.extend(
        validate_metrics_partition(
            nextest_toml,
            (repo_root / ".config/nextest.durability.filter").read_text(encoding="utf-8"),
        )
    )
    errors.extend(validate_archive_config(nextest_toml))
    ci_yml = (repo_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    smoke_edge = (repo_root / "scripts/ci/smoke_edge.sh").read_text(encoding="utf-8")
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    errors.extend(validate_workflow_ssot(ci_yml))
    errors.extend(validate_smoke_isolation(ci_yml, smoke_edge))
    errors.extend(validate_ci_profile(cargo_toml))
    errors.extend(validate_build_commands(
        (repo_root / "scripts/ci/pipeline.py").read_text(encoding="utf-8"),
        (repo_root / "scripts/ci/console_binary_audit.sh").read_text(encoding="utf-8"),
    ))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    total = sum(expanded_job_counts(ci_yml).values())
    print(
        f"Workflow SSOT check PASSED: {total}/{PR_JOB_CAP} PR checks, {len(packages)} packages in "
        f"{TEST_JOBS} test jobs, "
        f"LPT spread {plan['spread']:.1%} (loads {plan['loads_secs']})."
    )
    return 0


def verify_revision(scope: dict[str, Any]) -> None:
    for key, env in (("base_sha", "CI_BASE_SHA"), ("head_sha", "CI_HEAD_SHA"), ("revision", "GITHUB_SHA")):
        if scope[key] != os.environ.get(env, ""):
            raise SystemExit(f"Stale scope for {key}")


def load_shard_plan(path: pathlib.Path, job: int) -> dict[str, Any]:
    """The plan the `build` job cut test (job)'s archive from (`build-archive` writes it into
    every shard as PLAN_FILE). Test jobs run it as shipped and never re-derive the LPT plan."""
    plan = json.loads(path.read_text(encoding="utf-8"))
    verify_revision(plan["scope"])
    if plan.get("job") != job or len(plan.get("assignments", [])) != TEST_JOBS:
        raise SystemExit(f"{path}: shard plan is for test ({plan.get('job')}), not test ({job})")
    return plan


def cmd_plan(args: argparse.Namespace) -> int:
    if args.plan_file:
        if args.job is None:
            raise SystemExit("--plan-file needs --job")
        plan = load_shard_plan(pathlib.Path(args.plan_file), args.job)
    else:
        timings = load_timings(pathlib.Path(args.timings))
        seed_packages(timings, workspace_packages())
        plan = plan_test_jobs(timings)
    if args.job is None:
        print(json.dumps(plan, indent=2))
        return 0
    units = plan["assignments"][args.job - 1]
    out = {
        "units": " ".join(units),
        "has_deploy": str(DEPLOY_UNIT in units).lower(),
        "has_helm": str(DEPLOY_UNIT in units and
                        (not args.plan_file or "helm" in plan["scope"]["deploy_checks"])).lower(),
        "has_metrics": str(METRICS_UNIT in units).lower(),
        "load_secs": str(plan["loads_secs"][args.job - 1]),
    }
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if args.github_output and gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            for k, v in out.items():
                fh.write(f"{k}={v}\n")
    print(json.dumps(out))
    return 0


# --------------------------------------------------------------------------- execution


def read_proc_stat() -> tuple[int, int, int] | None:
    """Return (busy, iowait, total) jiffies from the aggregate `cpu` line of /proc/stat."""
    stat_path = pathlib.Path("/proc/stat")
    if not stat_path.is_file():
        return None
    parts = stat_path.read_text(encoding="utf-8").splitlines()[0].split()
    if len(parts) < 6 or parts[0] != "cpu":
        return None
    vals = [int(v) for v in parts[1:]]
    idle, iowait = vals[3], vals[4]
    total = sum(vals[:8])  # guest time is already included in user/nice
    return total - idle - iowait, iowait, total


def cpu_delta(start: tuple[int, int, int] | None, end: tuple[int, int, int] | None) -> tuple[float | None, float | None]:
    if not start or not end or end[2] <= start[2]:
        return None, None
    d_total = end[2] - start[2]
    return round(100.0 * (end[0] - start[0]) / d_total, 1), round(100.0 * (end[1] - start[1]) / d_total, 1)


_PRINT_LOCK = threading.Lock()


def _run_prefixed(
    label: str, cmd: list[str], env: dict[str, str] | None, cwd: str | None,
    stdout_path: str | None, *, forbid_compile: bool = False,
) -> int:
    proc = subprocess.Popen(
        cmd,
        env=env,
        cwd=cwd,
        stdout=open(stdout_path, "w", encoding="utf-8") if stdout_path else subprocess.PIPE,
        stderr=subprocess.STDOUT if not stdout_path else subprocess.PIPE,
        text=True,
        errors="replace",
    )
    stream = proc.stderr if stdout_path else proc.stdout
    assert stream is not None
    compiled = False
    for line in stream:
        if forbid_compile and ARCHIVE_COMPILE_RE.match(ANSI_ESCAPE_RE.sub("", line)):
            compiled = True
        with _PRINT_LOCK:
            sys.stdout.write(f"[{label}] {line}")
            sys.stdout.flush()
    rc = proc.wait()
    if compiled:
        print(f"[{label}] ERROR: shard archive compiled a crate; the shared CI graph must be fresh", file=sys.stderr)
        return 1
    return rc


def run_parallel(tasks: list[tuple[str, Callable[[], int]]]) -> dict[str, int]:
    """Run independent task chains concurrently; each is a thread waiting on its subprocesses."""
    results: dict[str, int] = {}

    def wrap(name: str, fn: Callable[[], int]) -> None:
        try:
            results[name] = fn()
        except Exception as exc:  # noqa: BLE001 - report and fail closed
            with _PRINT_LOCK:
                print(f"[{name}] ERROR: {exc}", file=sys.stderr)
            results[name] = 1

    threads = [threading.Thread(target=wrap, args=(n, f), name=n) for n, f in tasks]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


class JobRunner:
    """Run labelled phases, recording wall time and /proc/stat CPU and iowait for each."""

    def __init__(self) -> None:
        self.phases: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def phase(
        self,
        name: str,
        cmd: list[str],
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        stdout_path: str | None = None,
        *, forbid_compile: bool = False,
    ) -> int:
        cpu0, t0 = read_proc_stat(), time.monotonic()
        print(f"[{name}] argv={json.dumps(cmd)}", flush=True)
        rc = _run_prefixed(name, cmd, env, cwd, stdout_path, forbid_compile=forbid_compile)
        cpu, iowait = cpu_delta(cpu0, read_proc_stat())
        rec = {"phase": name, "secs": round(time.monotonic() - t0, 1), "cpu_pct": cpu, "iowait_pct": iowait, "exit_code": rc}
        with self._lock:
            self.phases.append(rec)
        return rc


def parse_junit_by_package(junit_path: pathlib.Path) -> dict[str, float]:
    if not junit_path.is_file():
        return {}
    sums: dict[str, float] = {}
    for tc in ET.parse(junit_path).getroot().iter("testcase"):
        pkg = tc.attrib.get("classname", "").split("::")[0]
        try:
            dur = float(tc.attrib.get("time", "0"))
        except ValueError:
            dur = 0.0
        sums[pkg] = round(sums.get(pkg, 0.0) + dur, 3)
    return sums


def listed_test_ids(list_json_path: pathlib.Path) -> set[str]:
    """Test IDs (`<binary-id> <test name>`) that match the filters in a `nextest list` JSON."""
    data = json.loads(list_json_path.read_text(encoding="utf-8"))
    return {
        f"{binary_id} {name}"
        for binary_id, suite in data["rust-suites"].items()
        for name, case in suite.get("testcases", {}).items()
        if case.get("filter-match", {}).get("status") == "matches"
    }


def count_listed_tests(list_json_path: pathlib.Path) -> int:
    return len(listed_test_ids(list_json_path))


def partition_errors(full: set[str], shards: list[set[str]]) -> list[str]:
    """Exactly-once proof for `count:k/N`: shards pairwise disjoint and their union is `full`."""
    errors: list[str] = []
    seen: dict[str, int] = {}
    for k, ids in enumerate(shards, start=1):
        for t in sorted(ids):
            if t in seen:
                errors.append(f"`{t}` listed in partitions {seen[t]} and {k}")
            seen[t] = k
    missing = sorted(full - set(seen))
    extra = sorted(set(seen) - full)
    if missing:
        errors.append(f"{len(missing)} tests in no partition, e.g. `{missing[0]}`")
    if extra:
        errors.append(f"{len(extra)} partitioned tests not in the unpartitioned list, e.g. `{extra[0]}`")
    return errors


def _unit_tag(unit: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", unit)


def archived_binaries(archive: pathlib.Path) -> set[str]:
    """Test binary ids in a nextest archive (its `binaries-metadata.json` member)."""
    member = "target/nextest/binaries-metadata.json"
    out = subprocess.run(
        ["tar", "--zstd", "-xOf", str(archive), member],
        check=True, capture_output=True,
    ).stdout
    return set(json.loads(out)["rust-binaries"])


def built_binaries(list_json: pathlib.Path) -> dict[str, str]:
    """Binary id -> binary name of every built test binary (`nextest list --list-type binaries-only`)."""
    data = json.loads(list_json.read_text(encoding="utf-8"))
    return {bid: meta["binary-name"] for bid, meta in data["rust-binaries"].items()}


def stage_binaries(
    workspace: pathlib.Path, binaries_json: pathlib.Path, binaries: tuple[str, ...],
    spawned: tuple[str, ...],
) -> list[str]:
    """Prove every required executable comes from this graph, and stage only fixed-unit inputs."""
    data = json.loads(binaries_json.read_text(encoding="utf-8"))
    produced = {
        b["path"]
        for bins in data.get("rust-build-meta", {}).get("non-test-binaries", {}).values()
        for b in bins
    }
    build_dir = workspace / CI_TARGET_DIR
    missing = [
        b for b in sorted(set(binaries) | set(spawned))
        if f"{CI_TARGET_DIR.removeprefix('target/')}/{b}" not in produced
        or not (build_dir / b).is_file() or not os.access(build_dir / b, os.X_OK)
    ]
    if missing:
        return missing
    staged = workspace / CI_BINS_DIR
    shutil.rmtree(staged, ignore_errors=True)
    if binaries:
        staged.mkdir(parents=True)
    for b in binaries:
        shutil.copy2(build_dir / b, staged / b)
    return []


def cmd_build_archive(args: argparse.Namespace) -> int:
    """Compile the scoped CI graph once, then filter/compress fresh per-shard archives."""
    workspace = pathlib.Path(args.workspace).resolve()
    cpus = runner_cpus()
    env = {**os.environ, "CARGO_BUILD_JOBS": str(cpus), "CARGO_TERM_COLOR": "never"}
    runner = JobRunner()
    cpu0, t0 = read_proc_stat(), time.monotonic()
    scope = json.loads(args.scope)
    verify_revision(scope)
    timings = scoped_timings(load_timings(pathlib.Path(args.timings)), scope)
    plan = plan_test_jobs(timings)
    packages = set(scope["test_packages"])
    build_packages = set(scope["build_packages"])
    build_only = build_packages - packages
    hotpath = scope["metrics_hotpath"]
    staged = staged_binaries(scope)
    spawned = tuple(sorted({
        binary for pkg in packages for binary in affected.SPAWN_BINARIES.get(pkg, ())
    }))
    if not hotpath:
        build_only.add(METRICS_UNIT)
    errors = verify_partitions(plan, packages, timings, max_spread=1.0, fixed_units=set(scope["fixed_units"]))
    if packages - build_packages:
        errors.append("affected test packages missing from build scope: " + ", ".join(sorted(packages - build_packages)))
    if errors:
        raise SystemExit("invalid affected plan: " + "; ".join(errors))
    print(f"build_packages={json.dumps(sorted(build_packages))}", flush=True)
    active_jobs = [j for j, units in enumerate(plan["assignments"], 1) if units]
    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"active_jobs={json.dumps(active_jobs, separators=(',', ':'))}\n")
    stage_root = workspace / SHARD_STAGE_DIR
    shutil.rmtree(stage_root, ignore_errors=True)
    work = workspace / "target" / "ci-archive"
    work.mkdir(parents=True, exist_ok=True)
    binaries_json = work / "binaries.json"
    specs = [shard_archive_spec(units, metrics_hotpath=hotpath, staged=bool(staged)) for units in plan["assignments"]]
    print(f"archive selection={json.dumps(specs)}", flush=True)
    archives = [workspace / shard_stage_dir(j) / ARCHIVE_FILE for j in range(1, TEST_JOBS + 1)]
    failed: list[str] = []
    proof: list[str] = []
    # The list and every archive share exactly the same package selection,
    # Cargo profile and build options; filters change only archival membership.
    pkg_flags = ["--workspace"] if scope["full"] else [
        flag for pkg in sorted(build_packages) for flag in ("-p", pkg)
    ]
    graph = ["--locked", "--cargo-profile", CI_CARGO_PROFILE, *pkg_flags, "--config-file", args.config_file]

    def archive_shard(job: int) -> int:
        spec, archive = specs[job - 1], archives[job - 1]
        archive.parent.mkdir(parents=True, exist_ok=True)
        if build_packages:
            tool_cfg = work / f"archive-include-{job}.toml"
            tool_cfg.write_text(archive_tool_config(spec["includes"]), encoding="utf-8")
            rc = runner.phase(
                f"archive test ({job})",
                ["cargo", "nextest", "archive", *graph,
                 "--tool-config-file", f"{ARCHIVE_TOOL}:{tool_cfg}", "-E", spec["filterset"],
                 "--archive-file", str(archive), *ARCHIVE_ZSTD_ARGS],
                env=env,
                cwd=str(workspace),
                forbid_compile=True,
            )
            if rc != 0:
                return rc
        overlay = workspace / shard_stage_dir(job)
        (overlay / PLAN_FILE).write_text(json.dumps({"job": job, "scope": scope, **plan}, indent=2) + "\n", encoding="utf-8")
        for rel in spec["runtime_files"]:
            shutil.copytree(workspace / rel, overlay / rel)
        return 0

    if active_jobs and build_packages:
        if runner.phase(
            "build tests",
            ["cargo", "nextest", "list", *graph, "--list-type", "binaries-only", "--message-format", "json"],
            env=env,
            cwd=str(workspace),
            stdout_path=str(binaries_json),
        ) != 0:
            failed.append("build tests")
        elif staged or spawned:
            missing = stage_binaries(workspace, binaries_json, staged, spawned)
            if missing:
                print(f"Missing staged binaries from CI test graph: {', '.join(missing)}", file=sys.stderr)
                failed.append("missing staged binaries: " + ", ".join(missing))
    if active_jobs and not failed:
        results = run_parallel([(f"archive test ({j})", lambda j=j: archive_shard(j)) for j in active_jobs])
        failed.extend(sorted(name for name, rc in results.items() if rc != 0))
    if active_jobs and build_packages and not failed:
        try:
            proof = archive_partition_errors(
                plan, built_binaries(binaries_json),
                [archived_binaries(a) if j in active_jobs else set() for j, a in enumerate(archives, 1)],
                build_only=build_only, metrics_hotpath=hotpath,
            )
        except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
            proof = [f"cannot read the built or archived binary lists: {exc}"]
        for err in proof:
            print(f"ARCHIVE PARTITION PROOF FAILED: {err}", file=sys.stderr)
        if proof:
            failed.append("archive partition proof")
    cpu, iowait = cpu_delta(cpu0, read_proc_stat())
    shard_bytes = [a.stat().st_size if a.is_file() else 0 for a in archives]
    # What each shard's bytes are made of, for `measure` to refresh the `archive_mib` manifest.
    content: list[dict[str, int]] = []
    if active_jobs and build_packages and not failed:
        try:
            sizes = content_key_sizes(json.loads(binaries_json.read_text(encoding="utf-8")), workspace / "target", path_bytes)
            content = [
                shard_content_bytes(units, b, sizes, metrics_hotpath=hotpath, staged=bool(staged))
                for units, b in zip(plan["assignments"], shard_bytes)
            ]
        except (OSError, ValueError, KeyError) as exc:
            print(f"ARCHIVE CONTENT SIZES FAILED: {exc}", file=sys.stderr)
            failed.append("archive content sizes")
    report = {
        "job": "build",
        "build_packages": sorted(build_packages),
        "units": [f"archive test ({j})" for j in active_jobs],
        "runner_cpus": cpus,
        "wall_secs": round(time.monotonic() - t0, 1),
        "planned_load_secs": "n/a",
        "work_cpu_pct": cpu,
        "work_iowait_pct": iowait,
        "archive_bytes": sum(shard_bytes),
        "shard_archive_bytes": shard_bytes,
        "shard_assignments": plan["assignments"],
        "shard_content_bytes": content,
        "shard_filtersets": [spec["filterset"] for spec in specs],
        "archive_partition_errors": proof,
        "phases": runner.phases,
        "failed": failed,
    }
    pathlib.Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    mib = " / ".join(f"{b / 2**20:.0f}" for b in shard_bytes)
    write_job_summary(report, title=f"build: per-shard nextest archives ({mib} MiB)")
    return 1 if failed else 0


def cmd_run_job(args: argparse.Namespace) -> int:
    workspace = pathlib.Path(args.workspace).resolve()
    plan = load_shard_plan(workspace / PLAN_FILE, args.job)
    scope = plan["scope"]
    units = plan["assignments"][args.job - 1]
    if not units:
        raise SystemExit(f"test ({args.job}): unexpected empty shard")
    if set(units).intersection(FIXED_UNITS) and "GAMJA_TEST_FAST_SYNC" in os.environ:
        raise SystemExit("deploy and metrics require GAMJA_TEST_FAST_SYNC unset")
    packages = sorted(u for u in units if unit_package(u) is not None and unit_partition(u) is None)
    shards = sorted(u for u in units if unit_partition(u) is not None)
    temp = pathlib.Path(args.temp_dir).resolve()
    temp.mkdir(parents=True, exist_ok=True)
    bin_dir = workspace / CI_BINS_DIR
    cfg = args.config_file
    cpus = runner_cpus()
    runner = JobRunner()
    print(
        f"test ({args.job}): units={units} planned_load={plan['loads_secs'][args.job - 1]}s "
        f"runner_cpus={cpus}"
    )

    # No phase may compile Rust: every phase runs under the failing `RUSTC` sentinel.
    base_env = rustc_guard_env(dict(os.environ), temp / "rustc-guard")
    cpu_start, wall_start = read_proc_stat(), time.monotonic()
    failed: list[str] = []

    archive = workspace / ARCHIVE_FILE
    if scope["build_packages"] and runner.phase("archive extract", ["tar", "--zstd", "-xf", str(archive), "-C", str(workspace)], env=base_env) != 0:
        failed.append("archive extract")
    reuse = archive_reuse_args(workspace)

    # One nextest invocation for the whole packages, one per partition shard.
    invocations: list[tuple[str, list[str], str | None]] = []
    if packages:
        invocations.append(("packages", [str(unit_package(p)) for p in packages], None))
    for shard in shards:
        invocations.append((shard, [str(unit_package(shard))], unit_partition(shard)))

    def nextest_list(profile: str, label: str, pkgs: list[str], partition: str | None, out: pathlib.Path) -> int:
        part = ["--partition", partition] if partition else []
        return runner.phase(
            label,
            ["cargo-nextest", "nextest", "list", "--config-file", cfg, "--profile", profile, *reuse,
             "--message-format", "json", "-E", profile_expr(profile, pkgs), *part],
            env=base_env,
            cwd=str(workspace),
            stdout_path=str(out),
        )

    def tests_chain() -> int:
        listing: dict[str, int] = {}
        proofs: dict[str, dict[str, Any]] = {}
        for name, pkgs, partition in invocations:
            tag = _unit_tag(name)
            for profile in PROFILES:
                out = temp / f"nextest-list-{profile}-{tag}.json"
                if nextest_list(profile, f"list {profile} {name}", pkgs, partition, out) != 0:
                    return 1
                listing[f"{profile} {name}"] = count_listed_tests(out)
                if partition is None:
                    continue
                # Exactly-once proof on the archived list: every `count:k/N` of this package.
                n = int(partition.rsplit("/", 1)[1])
                full_out = temp / f"proof-{profile}-{tag}-all.json"
                if nextest_list(profile, f"proof {profile} {name}", pkgs, None, full_out) != 0:
                    return 1
                parts: list[set[str]] = []
                for k in range(1, n + 1):
                    k_out = temp / f"proof-{profile}-{tag}-{k}.json"
                    if nextest_list(profile, f"proof {profile} {name} {k}/{n}", pkgs, f"count:{k}/{n}", k_out) != 0:
                        return 1
                    parts.append(listed_test_ids(k_out))
                full = listed_test_ids(full_out)
                errs = partition_errors(full, parts)
                if listed_test_ids(out) != parts[int(partition.split(":")[1].split("/")[0]) - 1]:
                    errs.append("own shard list differs from its proof list")
                proofs[f"{profile} {name}"] = {"tests": len(full), "per_partition": [len(x) for x in parts], "errors": errs}
                if errs:
                    for e in errs:
                        print(f"[{name}] PARTITION PROOF FAILED ({profile}): {e}", file=sys.stderr)
                    return 1
        report["listed_tests"] = listing
        report["partition_proofs"] = proofs
        rc_all = 0
        for name, pkgs, partition in invocations:
            tag = _unit_tag(name)
            for profile, sync in (("fast", "1"), ("durability", "0")):
                if not listing[f"{profile} {name}"]:
                    continue
                tmpdir = temp / f"gamja-{profile}"
                shutil.rmtree(tmpdir, ignore_errors=True)
                tmpdir.mkdir(parents=True)
                part = ["--partition", partition] if partition else []
                rc = runner.phase(
                    f"nextest {profile} {name}",
                    ["cargo-nextest", "nextest", "run", "--config-file", cfg, "--profile", profile, *reuse,
                     "--test-threads", str(cpus), "--no-fail-fast", "--no-tests=warn",
                     "-E", profile_expr(profile, pkgs), *part],
                    env={**base_env, "GAMJA_TEST_FAST_SYNC": sync, "TMPDIR": str(tmpdir)},
                    cwd=str(workspace),
                )
                shutil.rmtree(tmpdir, ignore_errors=True)
                # Keep a copy per invocation: the next run of this profile overwrites the JUnit.
                junit = workspace / "target" / "nextest" / profile / "junit.xml"
                if junit.is_file():
                    shutil.copy2(junit, temp / f"junit-{profile}-{tag}.xml")
                    junit.unlink()
                rc_all = rc_all or rc
        return rc_all

    def deploy_chain() -> int:
        env = {**base_env, "GAMJA_BIN_DIR": str(bin_dir)}
        components = scope["deploy_checks"]
        if components not in (["helm"], ["docker"], ["docker", "helm"]):
            raise SystemExit("Invalid deploy scope")
        checks = [
            ("run.sh --help", ["bash", "scripts/ci/run.sh", "--help"]),
            ("ci unittests", ["python3", "-m", "unittest", "scripts/ci/test_affected.py", "scripts/ci/test_pipeline.py"]),
        ] if scope["full"] else []
        if "docker" in components:
            checks.append(("seccomp check", ["python3", "scripts/ci/seccomp_profile.py", "--check"]))
        checks.append(("deploy render", ["python3", "scripts/ci/deploy.py",
                                         *(components if len(components) == 1 else []),
                                         "--binaries", ",".join(scope["deploy_binaries"])]))
        for name, cmd in checks:
            rc = runner.phase(f"deploy: {name}", cmd, env=env)
            if rc != 0:
                return rc
        return 0

    report: dict[str, Any] = {"job": args.job, "units": units, "packages": packages, "shards": shards, "runner_cpus": cpus}
    tasks: list[tuple[str, Callable[[], int]]] = []
    if not failed:
        if invocations:
            tasks.append(("tests", tests_chain))
        if DEPLOY_UNIT in units:
            tasks.append(("deploy", deploy_chain))
    results = run_parallel(tasks)
    failed.extend(name for name, rc in results.items() if rc != 0)

    # The metrics tail runs alone: ci_metrics asserts wall-clock bounds.
    if METRICS_UNIT in units and "archive extract" not in failed:
        rc = runner.phase(
            "metrics: ci unittests", ["python3", "-m", "unittest", "scripts/ci/test_metrics.py"], env=base_env,
        )
        collect_args = [
            "python3", "scripts/ci/metrics.py", "collect", "--bin-dir", str(bin_dir),
            "--binaries", ",".join(scope["metrics_binaries"]),
            "--cargo-lock", "Cargo.lock", "--commit", os.environ.get("GITHUB_SHA", "local"),
            "--out", str(temp / "metrics-current.json"),
        ]
        if args.metrics_baseline:
            collect_args += ["--baseline", args.metrics_baseline]
        if rc == 0 and scope["metrics_hotpath"]:
            hotpath = temp / "hotpath-metrics.json"
            collect_args += ["--hotpath", str(hotpath)]
            rc = runner.phase("metrics: hotpath", [str(bin_dir / HOTPATH_BINARY), "--json-out", str(hotpath)], env=base_env)
            if rc == 0:
                rc = runner.phase(
                    "metrics: ci_metrics tests",
                    ["cargo-nextest", "nextest", "run", "--config-file", cfg, "--profile", "fast", *reuse,
                     "--test-threads", str(cpus), "--no-fail-fast", "-E", metrics_filter_expr()],
                    env=base_env,
                    cwd=str(workspace),
                )
                junit = workspace / "target" / "nextest" / "fast" / "junit.xml"
                if junit.is_file():
                    shutil.copy2(junit, temp / "junit-metrics.xml")
        if rc == 0:
            rc = runner.phase("metrics: collect", collect_args, env=base_env)
        if rc != 0:
            failed.append("metrics")

    work_cpu, work_iowait = cpu_delta(cpu_start, read_proc_stat())
    tests_by_package: dict[str, dict[str, float]] = {}
    for profile in PROFILES:
        sums: dict[str, float] = {}
        for path in sorted(temp.glob(f"junit-{profile}-*.xml")):
            for pkg, secs in parse_junit_by_package(path).items():
                sums[pkg] = round(sums.get(pkg, 0.0) + secs, 3)
        tests_by_package[profile] = sums
    report.update(
        {
            "wall_secs": round(time.monotonic() - wall_start, 1),
            "planned_load_secs": plan["loads_secs"][args.job - 1],
            "work_cpu_pct": work_cpu,
            "work_iowait_pct": work_iowait,
            "phases": runner.phases,
            "tests_by_package": tests_by_package,
            "failed": failed,
        }
    )
    pathlib.Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    write_job_summary(report)
    return 1 if failed else 0


def write_job_summary(report: dict[str, Any], title: str | None = None) -> None:
    lines = [
        f"### {title or 'test (' + str(report['job']) + '): ' + ' '.join(report['units'])}",
        f"- Wall **{report['wall_secs']}s** (planned {report['planned_load_secs']}s incl. setup) | "
        f"work CPU **{report['work_cpu_pct']}%** | iowait **{report['work_iowait_pct']}%** | "
        f"listed tests {report.get('listed_tests', {})}",
        "",
        "| phase | secs | CPU % | iowait % | exit |",
        "|---|---|---|---|---|",
    ]
    for p in report["phases"]:
        lines.append(f"| {p['phase']} | {p['secs']} | {p['cpu_pct']} | {p['iowait_pct']} | {p['exit_code']} |")
    cpu = report["work_cpu_pct"]
    if cpu is not None and cpu < CPU_TARGET_PCT:
        below = [p["phase"] for p in report["phases"] if (p["cpu_pct"] or 0) < CPU_TARGET_PCT]
        lines.append(
            f"\nWork CPU {cpu}% < {CPU_TARGET_PCT:.0f}%: phases below target: {', '.join(below)} "
            "(iowait column is the measured I/O share; nextest runs are bounded by test sleeps, fsync and child processes)."
        )
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)


def cmd_parallel(args: argparse.Namespace) -> int:
    runner = JobRunner()
    cpu0, t0 = read_proc_stat(), time.monotonic()
    tasks = [
        (label, (lambda label=label, cmd=cmd: runner.phase(label, ["bash", "-euo", "pipefail", "-c", cmd])))
        for label, cmd in (item.split("=", 1) for item in args.cmd)
    ]
    results = run_parallel(tasks)
    cpu, iowait = cpu_delta(cpu0, read_proc_stat())
    write_job_summary(
        {"job": "parallel", "units": [t[0] for t in tasks], "wall_secs": round(time.monotonic() - t0, 1),
         "planned_load_secs": "n/a", "work_cpu_pct": cpu, "work_iowait_pct": iowait, "phases": runner.phases},
        title=f"parallel: {' '.join(t[0] for t in tasks)}",
    )
    bad = sorted(n for n, rc in results.items() if rc != 0)
    if bad:
        print(f"ERROR: failed: {', '.join(bad)}", file=sys.stderr)
        return 1
    return 0


# --------------------------------------------------------------------------- manifest upkeep


def write_timings(timings: dict[str, Any], path: pathlib.Path) -> None:
    head = {k: v for k, v in timings.items() if k != "units"}
    lines = ["{"] + [f" {json.dumps(k)}: {json.dumps(v)}," for k, v in head.items()] + [' "units": {']
    items = sorted(timings["units"].items())
    for i, (k, v) in enumerate(items):
        lines.append(f"  {json.dumps(k)}: {json.dumps(v)}" + ("," if i < len(items) - 1 else ""))
    lines += [" }", "}"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


_LOG_LINE = re.compile(r"^(test \((\d+)\))\t([^\t]*)\t\ufeff?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z ?(.*)$")
_SUMMARY_HEAD = re.compile(r"^### test \((\d+)\): (.*)$")
_SUMMARY_WALL = re.compile(r"^- Wall \*\*([\d.]+)s\*\*")
_SUMMARY_ROW = re.compile(r"^\| (.+?) \| ([\d.]+) \| [^|]* \| [^|]* \| -?\d+ \|$")


def parse_job_log(text: str) -> dict[int, dict[str, Any]]:
    """Per `test (N)` job of a raw `gh run view --log` dump: its step-summary units, wall,
    phases, the shard download (log span of DOWNLOAD_STEP) and the fixed setup/teardown
    overhead (job span from log timestamps minus download and work wall)."""
    jobs: dict[int, dict[str, Any]] = {}
    span: dict[int, list[float]] = {}
    download: dict[int, list[float]] = {}
    for raw in text.splitlines():
        m = _LOG_LINE.match(raw.lstrip("\ufeff"))
        if not m:
            continue
        job = int(m.group(2))
        whole, _, frac = m.group(4).partition(".")
        ts = time.mktime(time.strptime(whole, "%Y-%m-%dT%H:%M:%S")) + float(f"0.{frac or 0}")
        for spans, hit in ((span, True), (download, m.group(3) == DOWNLOAD_STEP)):
            if hit:
                lo, hi = spans.get(job, [ts, ts])
                spans[job] = [min(lo, ts), max(hi, ts)]
        content = m.group(5)
        head = _SUMMARY_HEAD.match(content)
        if head and int(head.group(1)) == job:
            jobs[job] = {"units": head.group(2).split(), "wall_secs": None, "phases": []}
            continue
        block = jobs.get(job)
        if block is None:
            continue
        wall = _SUMMARY_WALL.match(content)
        if wall and block["wall_secs"] is None:
            block["wall_secs"] = float(wall.group(1))
        row = _SUMMARY_ROW.match(content)
        if row and row.group(1) != "phase":
            block["phases"].append({"phase": row.group(1), "secs": float(row.group(2))})
    for job, block in jobs.items():
        lo, hi = download.get(job, [0.0, 0.0])
        block["download_secs"] = round(hi - lo, 1)
        if block["wall_secs"] is not None and job in span:
            block["overhead_secs"] = round(span[job][1] - span[job][0] - block["download_secs"] - block["wall_secs"], 1)
    return jobs


def _phase_sum(phases: list[dict[str, Any]], *prefixes: str) -> float:
    return sum(float(p["secs"]) for p in phases if any(p["phase"].startswith(x) for x in prefixes))


def parse_junit_stats(junit_path: pathlib.Path) -> dict[str, tuple[float, float]]:
    """Per package: (serial sum, longest single test) in seconds."""
    stats: dict[str, tuple[float, float]] = {}
    if not junit_path.is_file():
        return stats
    for tc in ET.parse(junit_path).getroot().iter("testcase"):
        pkg = tc.attrib.get("classname", "").split("::")[0]
        try:
            dur = float(tc.attrib.get("time", "0"))
        except ValueError:
            dur = 0.0
        total, longest = stats.get(pkg, (0.0, 0.0))
        stats[pkg] = (total + dur, max(longest, dur))
    return stats


_REPORT_DIR = re.compile(rf"^{REPORT_ARTIFACT}-(?:(\d+)-)?(\d+)$")
_BUILD_REPORT_DIR = re.compile(r"^build-report-(\d+)$")
MIB = float(2**20)


def measure_timings(
    timings: dict[str, Any],
    reports: list[pathlib.Path],
    logs: list[str],
    build_reports: list[pathlib.Path] | None = None,
) -> dict[str, Any]:
    """Rewrite the manifest from run-job reports (with their JUnit next to them), raw logs and
    `build-report-<attempt>` reports.

    Reports come from `test-report-<attempt>-<job>` artifact directories. A raw log of any
    attempt of the same plan contributes its per-job phase walls: each report's JUnit sums are
    scaled by max(phase wall over every source with the same job and units) / its own phase
    wall, so a package keeps the slowest attempt observed. Shards of one package in one attempt
    add up; attempts combine by maximum. Test jobs compile nothing, so only execution timings,
    the archive cost and the fixed units are measured: `archive_mib` keeps each content key's
    largest attributed size (`shard_content_bytes`) across the observed reports and preserves
    prior weights for unobserved keys, `archive_secs_per_mib` is the total
    download (DOWNLOAD_STEP span) plus extraction seconds over the total shard MiB of every job
    whose attempt's build report cut its archive, and `job_setup_secs` is the mean remaining
    span (setup and teardown, the same for every job).
    """
    out = json.loads(json.dumps(timings))
    log_jobs = [parse_job_log(text) for text in logs]
    per_attempt: dict[str, dict[str, dict[str, float]]] = {}
    fixed: dict[str, list[float]] = {u: [] for u in FIXED_UNITS}
    overhead: list[float] = []
    cpus: list[int] = []
    builds: dict[str, dict[str, Any]] = {}
    for path in build_reports or []:
        m = _BUILD_REPORT_DIR.match(path.parent.name)
        builds[m.group(1) if m else path.parent.name] = json.loads(path.read_text(encoding="utf-8"))
    archive_mib: dict[str, float] = {}
    include_keys = {INCLUDE_KEY_PREFIX + path for paths in ARCHIVE_INCLUDES.values() for path in paths}
    for build in builds.values():
        for content in build.get("shard_content_bytes", []):
            for key, size in content.items():
                if key.startswith(INCLUDE_KEY_PREFIX) and key not in include_keys:
                    continue
                archive_mib[key] = max(archive_mib.get(key, 0.0), size / MIB)
    archive_secs, archive_total_mib = 0.0, 0.0
    for blocks in log_jobs:
        overhead.extend(b["overhead_secs"] for b in blocks.values() if "overhead_secs" in b)
    for path in reports:
        m = _REPORT_DIR.match(path.parent.name)
        attempt = (m.group(1) or "0") if m else path.parent.name
        report = json.loads(path.read_text(encoding="utf-8"))
        job, units = int(report["job"]), list(report["units"])
        if report.get("runner_cpus"):
            cpus.append(int(report["runner_cpus"]))
        matching = [b for blocks in log_jobs for j, b in blocks.items() if j == job and b["units"] == units]
        sources = [report["phases"]] + [b["phases"] for b in matching]
        build = builds.get(attempt)
        if build and matching and build.get("shard_assignments", [])[job - 1 : job] == [units]:
            archive_secs += max(b["download_secs"] for b in matching) + _phase_sum(report["phases"], "archive extract")
            archive_total_mib += build["shard_archive_bytes"][job - 1] / MIB
        for unit, prefix in ((DEPLOY_UNIT, "deploy: "), (METRICS_UNIT, "metrics: ")):
            if _phase_sum(report["phases"], prefix):
                fixed[unit].append(max(_phase_sum(src, prefix) for src in sources))
        pkgs = sorted({unit_package(u) for u in units} - {None})
        acc = per_attempt.setdefault(attempt, {})
        for p in pkgs:
            acc.setdefault(str(p), {k: 0.0 for k in ("fast", "fast_max", "durability", "durability_max")})
        for profile in PROFILES:
            own = _phase_sum(report["phases"], f"nextest {profile}")
            scale = max(_phase_sum(src, f"nextest {profile}") for src in sources) / own if own > 0 else 1.0
            files = [path.parent / f"junit-{profile}.xml", *sorted(path.parent.glob(f"junit-{profile}-*.xml"))]
            for junit in files:
                for p, (total, longest) in parse_junit_stats(junit).items():
                    if p in acc:
                        acc[p][profile] += total * scale
                        acc[p][f"{profile}_max"] = max(acc[p][f"{profile}_max"], longest * scale)
    measured: dict[str, dict[str, float]] = {}
    for vals in per_attempt.values():
        for p, v in vals.items():
            best = measured.setdefault(p, dict(v))
            for k, val in v.items():
                best[k] = max(best[k], val)
    for p, v in measured.items():
        out["units"].setdefault(p, {}).update(v)
    for unit in out["units"].values():
        for k in list(unit):
            unit[k] = round(float(unit[k]), 1)
    if archive_mib:
        out["archive_mib"].update({k: round(v, 1) for k, v in archive_mib.items()})
        out["archive_mib"] = dict(sorted(out["archive_mib"].items()))
    if archive_total_mib > 0:
        out["archive_secs_per_mib"] = round(archive_secs / archive_total_mib, 4)
    out["fixed_units"] = {
        u: round(max(v), 1) if v else float(out.get("fixed_units", {}).get(u, 0.0)) for u, v in fixed.items()
    }
    if overhead:
        out["job_setup_secs"] = round(sum(overhead) / len(overhead), 1)
    if cpus:
        out["runner_cpus"] = max(cpus)
    return out


def cmd_measure(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    reports = sorted(pathlib.Path(p) for p in glob.glob(args.reports, recursive=True))
    if not reports:
        print(f"ERROR: no run-job reports match {args.reports}", file=sys.stderr)
        return 1
    logs = [pathlib.Path(p).read_text(encoding="utf-8", errors="replace") for p in args.log]
    builds = sorted(pathlib.Path(p) for p in glob.glob(args.build_reports, recursive=True)) if args.build_reports else []
    measured = measure_timings(timings, reports, logs, builds)
    if args.doc:
        measured["_doc"] = args.doc
    write_timings(measured, path)
    print(f"measured {len(reports)} reports, {len(builds)} build reports and {len(logs)} logs into {path}")
    return 0


def cmd_seed_timings(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    added = seed_packages(timings, workspace_packages(pathlib.Path(args.repo_root)))
    write_timings(timings, path)
    print(f"seeded: {', '.join(added) or 'nothing'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Gamja six-job CI pipeline helper")
    sub = p.add_subparsers(dest="command", required=True)

    p_cw = sub.add_parser("check-workflow", help="Verify workspace coverage, LPT plan, partitions, ci.yml topology")
    p_cw.add_argument("--repo-root", default=str(REPO_ROOT))
    p_cw.set_defaults(func=cmd_check_workflow)

    sub.add_parser("compiler-cache-key", help="Resolve and log rolling compiler cache keys").set_defaults(
        func=cmd_compiler_cache_key,
    )

    sub.add_parser("compiler-cache-summary", help="Write restored compiler cache key summary").set_defaults(
        func=cmd_compiler_cache_summary,
    )

    sub.add_parser("install-mold", help="Verify the pinned mold archive before installing it").set_defaults(
        func=cmd_install_mold,
    )

    p_pl = sub.add_parser("plan", help="Print the LPT plan for the test jobs")
    p_pl.add_argument("--job", type=int, choices=range(1, TEST_JOBS + 1), default=None)
    p_pl.add_argument("--github-output", action="store_true")
    p_pl.add_argument("--timings", default=str(TIMINGS_PATH))
    p_pl.add_argument("--plan-file", default=None, help=f"the shard plan the build shipped ({PLAN_FILE})")
    p_pl.set_defaults(func=cmd_plan)

    p_ba = sub.add_parser("build-archive", help="Compile once into one nextest archive per test job")
    p_ba.add_argument("--workspace", required=True)
    p_ba.add_argument("--scope", required=True, help="affected.py ci-scope JSON job output")
    p_ba.add_argument("--report-out", required=True)
    p_ba.add_argument("--config-file", default=".config/nextest.toml")
    p_ba.add_argument("--timings", default=str(TIMINGS_PATH))
    p_ba.set_defaults(func=cmd_build_archive)

    p_rj = sub.add_parser("run-job", help="Run one test job's units from its shard archive")
    p_rj.add_argument("--job", type=int, required=True, choices=range(1, TEST_JOBS + 1))
    p_rj.add_argument("--workspace", required=True)
    p_rj.add_argument("--temp-dir", required=True)
    p_rj.add_argument("--report-out", required=True)
    p_rj.add_argument("--metrics-baseline", help="Restored main metrics snapshot (missing is allowed)")
    p_rj.add_argument("--config-file", default=".config/nextest.toml")
    p_rj.set_defaults(func=cmd_run_job)

    p_par = sub.add_parser("parallel", help="Run independent commands concurrently")
    p_par.add_argument("--cmd", action="append", required=True, help="label=shell command")
    p_par.set_defaults(func=cmd_parallel)

    p_me = sub.add_parser("measure", help="Rewrite the manifest from run-job reports, JUnit and raw logs")
    p_me.add_argument(
        "--reports", required=True,
        help=f"glob of job-report.json inside downloaded `{REPORT_ARTIFACT}-<attempt>-<job>` directories",
    )
    p_me.add_argument("--log", action="append", default=[], help="raw `gh run view --log` dump of an attempt")
    p_me.add_argument(
        "--build-reports", default=None,
        help="glob of build-report.json inside downloaded `build-report-<attempt>` directories (archive sizes)",
    )
    p_me.add_argument("--doc", default=None, help="replace the manifest `_doc` provenance note")
    p_me.add_argument("--timings", default=str(TIMINGS_PATH))
    p_me.set_defaults(func=cmd_measure)

    p_st = sub.add_parser("seed-timings", help="Seed manifest entries for new workspace packages")
    p_st.add_argument("--timings", default=str(TIMINGS_PATH))
    p_st.add_argument("--repo-root", default=str(REPO_ROOT))
    p_st.set_defaults(func=cmd_seed_timings)

    sub.add_parser("ci-profile", help="Print the shared host CI Cargo profile directory").set_defaults(
        func=lambda _args: print(CI_CARGO_PROFILE) or 0
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
