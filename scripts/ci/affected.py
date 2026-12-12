#!/usr/bin/env python3
"""Component-based affected-crate runner using pure Python 3 stdlib + git + cargo metadata.

Computes directly edited Rust workspace crates and (by default) their transitive
reverse-dependents so local dev loops build, lint, and test only affected components.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import re
import tarfile
import tempfile

from deploy import MANIFEST, REQUIRED_BINARIES

ROOT = Path(__file__).resolve().parents[2]
# Feature-unification build-only crate (`scripts/ci/workspace_hack.py`): included in every
# non-empty CI compile/clippy scope so narrowed `-p` builds resolve identical third-party
# features to full `main` `--workspace` builds; never scheduled as a test package.
WORKSPACE_HACK_PACKAGE = "workspace-hack"
# Workspace-wide inputs: a change to any of them selects every workspace crate (local loops and
# the CI scope alike), because each one can change how every crate compiles or lints.
WORKSPACE_TRIGGER_FILES = frozenset({
    "Cargo.toml", "Cargo.lock", ".mise.toml", "deny.toml", "rustfmt.toml", ".rustfmt.toml",
    ".config/nextest.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/config",
    ".cargo/config.toml",
    "clippy.toml",
    ".clippy.toml",
    ".github/workflows/ci.yml",
    "scripts/ci/affected.py",
    "scripts/ci/pipeline.py",
    "scripts/ci/workspace_hack.py",
    "scripts/ci/workspace_hack_host.py",
    "scripts/ci/timings.json",
    "scripts/ci/run.sh",
})
WORKSPACE_TRIGGER_PREFIXES = (
    ".cargo/", ".github/workflows/", ".config/", "scripts/chaos/",
    "rust-toolchain",
    # Every file in the synthetic crate can affect the shared compile graph.
    "crates/workspace-hack/",
)
# The feature-isolated console audit (#717) runs when `gamja-console` is in the affected closure
# or the audit script itself changed (#976).
CONSOLE_PACKAGE = "gamja-console"
CONSOLE_AUDIT_SCRIPT = "scripts/ci/console_binary_audit.sh"
# Test-only process edges, in the direction consumer -> executable names.
# The guard in test_affected.py proves this table against the actual test sources.
SPAWN_BINARIES = {
    "gamja": (
        "gamja", "gamja-agent", "gamja-console-admin", "gamja-console-user",
        "gamja-controller", "gamja-gw-nfs", "gamja-gw-registry", "gamja-gw-s3",
        "gamja-gw-table", "gamja-gw-webdav", "gamja-id",
    ),
}
BINARY_PACKAGES = {c["binary"]: c["package"] for c in MANIFEST["components"]}
FIXED_CONSUMERS = frozenset({"deploy", "metrics"})


@dataclass(frozen=True)
class InputOwner:
    packages: tuple[str, ...] = ()
    units: tuple[str, ...] = ()
    # These CI tests read non-Rust or rendered artifacts, not Rust source: no clippy or reverse closure.
    runtime_tests: tuple[str, ...] = ()


# One owner table for files (exact) and directories (trailing slash). An empty
# owner is intentional; an unrecognized path still fails closed in CI.
NON_RUST_PACKAGE_INPUTS = {
    "docs/openapi/gamja-console.yaml": InputOwner(packages=(CONSOLE_PACKAGE,)),
    "crates/dashboard/web/": InputOwner(units=("web",), runtime_tests=("dashboard",)),
    # crates/contracts/tests/architecture/ssot_guards.rs::wave7f_track2_k8s_enroll_and_deploy_guards
    # crates/contracts/tests/architecture/ssot_guards.rs::edge_deployment_env_keys_are_registered_in_model
    # crates/id-vault/src/tests_verify_email.rs::emailed_confirmation_flow_passes_public_ingress_routing_boundary
    "deploy/helm/templates/ingress.yaml": InputOwner(units=("helm",), runtime_tests=("contracts", "id-vault")),
    "deploy/helm/": InputOwner(units=("helm",), runtime_tests=("contracts",)),
    "deploy/docker/": InputOwner(units=("docker", "smoke"), runtime_tests=("contracts",)),
    "deploy/": InputOwner(units=("deploy", "smoke"), runtime_tests=("contracts",)),
    # Both deploy scripts feed crates/contracts/tests/architecture/ssot_guards.rs::
    # edge_deployment_env_keys_are_registered_in_model.
    # deploy.py also owns the manifest and CLI selection parser used by metrics.
    "scripts/ci/deploy.py": InputOwner(units=("deploy", "metrics", "smoke"), runtime_tests=("contracts",)),
    "scripts/ci/deploy_edge.py": InputOwner(units=("deploy",), runtime_tests=("contracts",)),
    "scripts/ci/metrics.py": InputOwner(units=("metrics",)),
    "scripts/ci/test_metrics.py": InputOwner(units=("metrics",)),
    "scripts/ci/seccomp_profile.py": InputOwner(units=("deploy", "smoke")),
    # crates/contracts/tests/architecture/ssot_guards.rs::edge_deployment_env_keys_are_registered_in_model
    "scripts/ci/smoke_edge.sh": InputOwner(units=("smoke",), runtime_tests=("contracts",)),
    CONSOLE_AUDIT_SCRIPT: InputOwner(units=("console", "web")),
    "apps/website/content/docs/": InputOwner(runtime_tests=("contracts",)),
    "apps/website/": InputOwner(),
    "drivers/": InputOwner(packages=("gamja-csi",)),
    "examples/": InputOwner(),
    **dict.fromkeys((
        "README.md", "AGENTS.md", "SECURITY.md", "LICENSE", "LICENSE.md", "CONTRIBUTING.md",
        "CHANGELOG.md", "scripts/ci/README.md", ".github/pull_request_template.md",
    ), InputOwner()),
}


def smoke_packages() -> set[str]:
    """Use the exact Cargo owners built by the Compose harness, without sourcing it."""
    script = (ROOT / "scripts/ci/smoke_edge.sh").read_text(encoding="utf-8")
    match = re.search(r"^COMPONENTS=\(([^)]+)\)$", script, re.MULTILINE)
    if not match:
        raise ValueError("missing smoke components")
    packages = set()
    for entry in match[1].split():
        _, package, binary, _, _ = entry.split(":")
        if BINARY_PACKAGES.get(binary) != package:
            raise ValueError("unresolved smoke binary")
        packages.add(package)
    return packages


def input_owner(path: str) -> InputOwner | None:
    if path in NON_RUST_PACKAGE_INPUTS:
        return NON_RUST_PACKAGE_INPUTS[path]
    prefix = max(
        (p for p in NON_RUST_PACKAGE_INPUTS if p.endswith("/") and path.startswith(p)),
        key=len, default=None,
    )
    if prefix is not None:
        return NON_RUST_PACKAGE_INPUTS[prefix]
    if path.startswith("docs/") and path.endswith((".md", ".mdx")):
        return InputOwner()
    return None


def is_workspace_trigger(path: str) -> bool:
    return path in WORKSPACE_TRIGGER_FILES or path.startswith(WORKSPACE_TRIGGER_PREFIXES)


def spawn_build_packages(consumers: set[str]) -> set[str]:
    return {
        BINARY_PACKAGES[binary]
        for consumer in consumers for binary in SPAWN_BINARIES.get(consumer, ())
    }


def spawn_test_packages(packages: set[str]) -> set[str]:
    return {
        consumer for consumer in SPAWN_BINARIES
        if spawn_build_packages({consumer}) & packages
    }


def run_capture(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=ROOT, text=True, capture_output=True, check=False)
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"command failed: {args}"
        raise SystemExit(detail)
    return result


def git_ref_exists(ref: str) -> bool:
    return run_capture(["git", "rev-parse", "--verify", "--quiet", ref], check=False).returncode == 0


def detect_base_ref(explicit: str | None) -> str | None:
    if explicit:
        if not git_ref_exists(explicit):
            raise SystemExit(f"affected.py: base ref not found: {explicit}")
        return explicit
    for candidate in ("origin/main", "main", "HEAD~1"):
        if git_ref_exists(candidate):
            return candidate
    return None


def collect_changed_files(base_ref: str | None) -> list[str]:
    commands = [
        ["git", "diff", "--cached", "--name-only", "--no-renames", "-z"],
        ["git", "diff", "--name-only", "--no-renames", "-z"],
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
    ]
    if base_ref:
        commands.append(["git", "diff", "--name-only", "--no-renames", "-z", f"{base_ref}...HEAD"])
    return sorted({path for cmd in commands for path in run_capture(cmd).stdout.split("\0") if path})


def load_workspace_metadata() -> dict:
    return json.loads(run_capture(["cargo", "metadata", "--format-version=1", "--no-deps"]).stdout)


def workspace_packages(metadata: dict) -> list[dict]:
    members = set(metadata["workspace_members"])
    return [pkg for pkg in metadata["packages"] if pkg["id"] in members]


def workspace_names(metadata: dict) -> set[str]:
    return {pkg["name"] for pkg in workspace_packages(metadata)}


def revision_metadata(sha: str) -> dict:
    """Inspect manifests in isolation. Never source a revision's scripts or Cargo config."""
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp, "snapshot.tar")
        subprocess.run(["git", "archive", "--output", str(archive), sha], cwd=ROOT, check=True)
        with tarfile.open(archive) as tar:
            tar.extractall(Path(tmp, "tree"), filter="data")
        manifest = Path(tmp, "tree", "Cargo.toml")
        raw = subprocess.check_output([
            "cargo", "metadata", "--format-version=1", "--all-features", "--locked",
            "--manifest-path", str(manifest),
        ], cwd=ROOT)
        metadata = json.loads(raw)
        resolve_edges(metadata)
        return metadata


def resolve_edges(metadata: dict) -> None:
    """Normalize resolved IDs (including renamed dependencies) to workspace adjacency."""
    names = {pkg["id"]: pkg["name"] for pkg in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    members = set(metadata["workspace_members"])
    if not members or not members <= nodes.keys() or names.keys() != nodes.keys():
        raise ValueError("incomplete Cargo graph")
    if len({names[key] for key in members}) != len(members):
        raise ValueError("ambiguous workspace package")
    for node in nodes.values():
        if not set(node["dependencies"]) <= names.keys():
            raise ValueError("unresolved dependency")
    for pkg in workspace_packages(metadata):
        deps = nodes[pkg["id"]]["dependencies"]
        pkg["dependencies"] = [{"name": names[key]} for key in deps if key in members]


def select(paths, graphs, *, local=False, changed_only=False):
    reverse = {}
    roots = []
    tests = set()
    runtime = set()
    reasons = {}
    unknown = set()
    for graph in graphs:
        root = Path(graph["workspace_root"])
        folders = {}
        roots.append(folders)
        for pkg in workspace_packages(graph):
            name = pkg["name"]
            folder = Path(pkg["manifest_path"]).parent.relative_to(root).as_posix() + "/"
            folders[folder] = name
            for dep in pkg["dependencies"]:
                reverse.setdefault(dep["name"], set()).add(name)

    for path in paths:
        owner = input_owner(path)
        if owner:
            runtime.update(owner.runtime_tests)
            for name in owner.packages:
                reasons[name] = path
            if not local:
                continue
        matched = False
        for folders in roots:
            folder = max((key for key in folders if path.startswith(key)), key=len, default=None)
            if folder is None:
                continue
            matched = True
            name = folders[folder]
            if not local and path[len(folder):].startswith("tests/"):
                tests.add(name)
            else:
                reasons[name] = path
        if not matched and owner is None:
            unknown.add(path)

    direct = set(reasons)
    if not changed_only:
        queue = deque(sorted(direct))
        while queue:
            current = queue.popleft()
            for dependent in sorted(reverse.get(current, ())):
                if dependent not in reasons:
                    reasons[dependent] = f"depends on {current}"
                    queue.append(dependent)
    return direct, reasons, tests, runtime, unknown


def compute_affected(changed_files, metadata, *, changed_only):
    direct, reasons, _, tests, _ = select(changed_files, [metadata], local=True, changed_only=changed_only)
    names = workspace_names(metadata)
    full = not changed_only and any(map(is_workspace_trigger, changed_files))
    selected = names if full else (set(reasons) | tests) & names
    return full, sorted((direct | tests) & names), sorted(selected), sorted(names)


def ci_scope(changed_files, metadata, *, full=False, base_metadata=None, fallback=""):
    paths = sorted(set(changed_files))
    graphs = [metadata] if base_metadata is None else [base_metadata, metadata]
    direct, reasons, tests, runtime, unknown = select(paths, graphs)
    names = workspace_names(metadata)
    triggers = sorted(filter(is_workspace_trigger, paths))
    if triggers:
        fallback = "global input: " + triggers[0]
    elif unknown:
        fallback = "unknown owner: " + min(unknown)
    elif runtime - names or (tests | direct) - names - workspace_names(graphs[0]):
        fallback = "unresolved consumer"
    elif not paths and not fallback and not full:
        fallback = "empty diff"
    owners = [owner for path in paths if (owner := input_owner(path)) is not None]
    units = {unit for owner in owners for unit in owner.units}
    has_consumer = runtime or units or (tests | reasons.keys()) & names
    inert = len(owners) == len(paths) and all(owner == InputOwner() for owner in owners)
    if not (full or fallback or has_consumer or inert):
        fallback = "no surviving owner"
    full = full or bool(fallback)
    testable_all = names - {WORKSPACE_HACK_PACKAGE}
    rust_packages = testable_all if full else set(reasons) & testable_all
    packages = rust_packages | ((runtime | tests) & testable_all)
    test_packages = packages | (spawn_test_packages(rust_packages) & testable_all)
    rust_binaries = sorted(binary for binary in REQUIRED_BINARIES
                           if full or BINARY_PACKAGES[binary] in rust_packages)
    deploy = units & {"helm", "docker"}
    if "deploy" in units:
        deploy.update(("helm", "docker"))
    deploy_binaries = REQUIRED_BINARIES if deploy else rust_binaries
    if rust_binaries:
        deploy.update(("helm", "docker"))
    hotpath = full or "bench" in test_packages
    fixed = units & FIXED_CONSUMERS
    if deploy:
        fixed.add("deploy")
    if hotpath or rust_binaries:
        fixed.add("metrics")
    build = test_packages | spawn_build_packages(test_packages) | {BINARY_PACKAGES[b] for b in deploy_binaries}
    if build and WORKSPACE_HACK_PACKAGE in names:
        build.add(WORKSPACE_HACK_PACKAGE)
    clippy_packages = rust_packages | (tests & testable_all)
    if clippy_packages and not full and WORKSPACE_HACK_PACKAGE in names:
        clippy_packages.add(WORKSPACE_HACK_PACKAGE)
    console = full or CONSOLE_PACKAGE in rust_packages or "console" in units
    smoke = full or "smoke" in units or bool(rust_packages & smoke_packages())
    lint = full or bool(clippy_packages) or console or smoke
    web = full or "dashboard" in rust_packages or "web" in units
    selected = test_packages | fixed
    signals = {"lint": lint, "web": web, "console": console, "smoke": smoke}
    explanations = {name: reasons.get(name, "test input" if name in tests else "runtime consumer")
                    for name in sorted(selected)}
    for name, active in signals.items():
        if active:
            explanations[name] = "declared input or affected package"
    for name in sorted((build & names) - selected):
        explanations[name] = "build prerequisite"
    if full:
        explanations = dict.fromkeys(explanations, "full run")
    return {
        "base_sha": os.getenv("CI_BASE_SHA", ""),
        "head_sha": os.getenv("CI_HEAD_SHA", ""),
        "revision": os.getenv("GITHUB_SHA", ""),
        "changed_paths": paths,
        "fallback": fallback or ("full run" if full else ""),
        "empty_reason": "explicitly inert inputs" if not (selected or web or lint) else "",
        "reasons": explanations,
        "excluded_checks": sorted(name for name, active in signals.items() if not active),
        "excluded": sorted((testable_all | FIXED_CONSUMERS) - selected),
        "deploy_checks": sorted(deploy),
        "dag": full or any(p.endswith("/Cargo.toml") for p in paths),
        "ui": web or console or bool(build & {"dashboard", CONSOLE_PACKAGE}),
        "full": full,
        "packages": sorted(packages),
        "test_packages": sorted(test_packages),
        "clippy_packages": sorted(clippy_packages),
        "build_packages": sorted(build & names),
        "fixed_units": sorted(fixed),
        "deploy_binaries": sorted(deploy_binaries),
        "metrics_binaries": sorted(rust_binaries),
        "metrics_hotpath": hotpath,
        **signals,
    }


def format_ci_scope(scope: dict[str, object]) -> list[str]:
    """Serialize the sole scope for GitHub job outputs, plus gates for individual steps."""
    clippy_packages = scope["clippy_packages"]
    clippy = "--workspace" if scope["full"] else " ".join(f"-p {name}" for name in clippy_packages)
    active = bool(scope["lint"] or scope["build_packages"] or scope["fixed_units"] or scope["web"])
    return [
        f"scope={json.dumps(scope, separators=(',', ':'))}",
        f"clippy_scope={clippy}",
        f"active={str(active).lower()}",
        f"lint={str(scope['lint']).lower()}",
        f"build={str(bool(scope['build_packages'] or scope['fixed_units'])).lower()}",
        f"metrics={str('metrics' in scope['fixed_units']).lower()}",
        *(f"{key}={str(scope[key]).lower()}" for key in ("console", "web", "smoke", "ui", "dag", "full")),
    ]


def committed_scope(base, head, *, full=False):
    scope = plan_diff(base, head, full=full)
    scope["base_sha"] = base or os.getenv("CI_BASE_SHA", "")
    scope["head_sha"] = head or ""
    return scope


def plan_diff(base, head, *, full):
    metadata = load_workspace_metadata()
    paths = []
    try:
        if not full:
            if not all(re.fullmatch(r"[0-9a-f]{40}", ref or "") for ref in (base, head)):
                raise ValueError("missing revision")
            raw = subprocess.check_output(
                ["git", "diff", "--no-renames", "--name-only", "-z", base, head, "--"], cwd=ROOT,
            )
            if not raw.endswith(b"\0"):
                raise ValueError("empty or incomplete diff")
            paths = raw[:-1].decode().split("\0")
            if not all(paths):
                raise ValueError("invalid path record")
            if not any(map(is_workspace_trigger, paths)):
                before, after = revision_metadata(base), revision_metadata(head)
                if workspace_names(after) != workspace_names(metadata):
                    raise ValueError("checkout inventory mismatch")
                return ci_scope(paths, after, base_metadata=before)
        return ci_scope(paths, metadata, full=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as exc:
        return ci_scope(paths, metadata, full=True, fallback=f"diff or graph unavailable: {type(exc).__name__}")


def run_passthrough(args: list[str], *, env: dict[str, str] | None = None) -> int:
    print(f"+ {' '.join(args)}", flush=True)
    return subprocess.run(args, cwd=ROOT, env=env, check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=("build", "test", "lint", "list", "ci-scope"),
        help="Action to execute on affected workspace crates (`ci-scope`: shared CI scope as $GITHUB_OUTPUT lines)",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Git base ref for `<base>...HEAD` diff (default: origin/main, main, or HEAD~1)",
    )
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Include strictly directly edited crate(s) without transitive reverse-dependents or workspace fallback",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON (list mode only)",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="ci-scope only: select the whole workspace without diffing (main pushes)",
    )
    args, extra_args = parser.parse_known_args()
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]
    if args.mode == "list" and extra_args:
        parser.error(f"unrecognized arguments for list mode: {' '.join(extra_args)}")

    if args.mode == "ci-scope":
        if extra_args or args.changed_only or args.json:
            parser.error("ci-scope takes only --base or --full")
        scope = committed_scope(args.base, os.getenv("CI_HEAD_SHA"), full=args.full)
        if args.base and args.base != os.getenv("CI_BASE_SHA", args.base):
            raise SystemExit("scope base does not match the event")
        for line in format_ci_scope(scope):
            print(line)
            print(f"affected.py ci-scope: {line}", file=sys.stderr)
        return 0

    base_ref = detect_base_ref(args.base)
    changed_files = collect_changed_files(base_ref)
    metadata = load_workspace_metadata()
    workspace_fallback, direct, affected, all_names = compute_affected(
        changed_files,
        metadata,
        changed_only=args.changed_only,
    )

    if args.mode == "list":
        if args.json:
            print(json.dumps({
                "base_ref": base_ref,
                "changed_only": args.changed_only,
                "workspace_fallback": workspace_fallback,
                "changed_files_count": len(changed_files),
                "direct": direct,
                "affected": affected,
            }, indent=2))
        elif workspace_fallback:
            print(f"--workspace ({len(all_names)} crates; triggered by root Cargo/nextest file change)")
            for name in all_names:
                print(name)
        elif not affected:
            print("(no Rust workspace crates affected)")
        else:
            for name in affected:
                print(name)
        return 0

    if not workspace_fallback and not affected:
        print(f"affected.py: 0 Rust workspace crates affected; skipping {args.mode}.")
        return 0

    pkg_flags = ["--workspace"] if workspace_fallback else [
        flag for pkg in affected for flag in ("-p", pkg)
    ]

    if args.mode == "build":
        return run_passthrough(["cargo", "build", "--locked", *pkg_flags, *extra_args])

    if args.mode == "lint":
        if "--" in extra_args:
            return run_passthrough([
                "cargo", "clippy", "--locked", *pkg_flags, "--all-targets", *extra_args, "-D", "warnings",
            ])
        return run_passthrough([
            "cargo", "clippy", "--locked", *pkg_flags, "--all-targets", *extra_args, "--", "-D", "warnings",
        ])

    if args.mode == "test":
        test_packages = set(affected)
        if not args.changed_only:
            test_packages |= spawn_test_packages(test_packages)
        if not workspace_fallback:
            pkg_flags = [flag for pkg in sorted(test_packages) for flag in ("-p", pkg)]
        spawned = spawn_build_packages(test_packages)
        if spawned:
            build_flags = [flag for pkg in sorted(spawned) for flag in ("-p", pkg)]
            rc = run_passthrough(["cargo", "build", "--locked", *build_flags])
            if rc != 0:
                return rc
        env = dict(os.environ, GAMJA_TEST_FAST_SYNC="1")
        return run_passthrough(
            ["cargo", "nextest", "run", "--config-file", ".config/nextest.toml", "--locked", *pkg_flags, "--profile", "fast", *extra_args],
            env=env,
        )

    raise SystemExit(f"affected.py: unsupported mode: {args.mode}")


if __name__ == "__main__":
    sys.exit(main())
