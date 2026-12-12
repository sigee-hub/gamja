#!/usr/bin/env python3
"""Unit tests for the shared CI scope in scripts/ci/affected.py."""
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import NamedTuple
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import affected  # noqa: E402
import pipeline  # noqa: E402

ROOT = "/ws"
# contracts <- core <- mid <- leaf and contracts <- id-vault <- gamja-id; MSA packages have
# independent spawn edges. This lets deploy/smoke runtime_tests prove no reverse closure.
GRAPH = {
    "contracts": ("crates/contracts", []),
    "core": ("crates/core", ["contracts"]),
    "mid": ("crates/mid", ["core", "serde"]),
    "leaf": ("apps/leaf", ["mid"]),
    "gamja-console": ("apps/console", ["dashboard"]),
    "gamja-agent": ("apps/agent", ["contracts"]),
    "gamja-csi": ("apps/csi", []),
    "gamja-gw-sqs": ("apps/gw-sqs", ["sqs"]),
    "gamja-id": ("apps/id-vault", ["id-vault"]),
    "gamja": ("apps/cli", []),
    "bench": ("apps/bench", []),
    "dashboard": ("crates/dashboard", []),
    "id-vault": ("crates/id-vault", ["contracts"]),
    "tool": ("crates/tool", []),
    "sqs": ("crates/sqs", []),
}


def _metadata() -> dict:
    packages = [
        {
            "id": f"{name} 0.1.0",
            "name": name,
            "version": "0.1.0",
            "source": None,
            "manifest_path": f"{ROOT}/{path}/Cargo.toml",
            "dependencies": [{"name": dep, "kind": "dev"} for dep in deps],
        }
        for name, (path, deps) in GRAPH.items()
    ]
    return {"workspace_root": ROOT, "workspace_members": [p["id"] for p in packages], "packages": packages}


class CiScopeTest(unittest.TestCase):
    def scope(self, *files: str) -> dict:
        return affected.ci_scope(sorted(files), _metadata())

    def test_leaf_crate_selects_only_itself(self) -> None:
        scope = self.scope("apps/leaf/src/main.rs")
        self.assertEqual(scope["packages"], ["leaf"])
        self.assertEqual(scope["build_packages"], ["leaf"])
        self.assertEqual(scope["fixed_units"], [])
        self.assertFalse(scope["console"])
        self.assertIn("clippy_scope=-p leaf", affected.format_ci_scope(scope))

    def test_core_crate_selects_its_reverse_dependency_closure(self) -> None:
        scope = self.scope("crates/core/src/lib.rs")
        self.assertEqual(scope["packages"], ["core", "leaf", "mid"])
        self.assertFalse(scope["full"])

    def test_msa_binary_spawn_edges_select_consumers_and_compile_inputs(self) -> None:
        scope = self.scope("apps/agent/src/main.rs")
        self.assertEqual(scope["packages"], ["gamja-agent"])
        self.assertEqual(scope["test_packages"], ["gamja", "gamja-agent"])
        self.assertIn("clippy_scope=-p gamja-agent", affected.format_ci_scope(scope))
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertEqual(scope["build_packages"], ["gamja", "gamja-agent", "gamja-console", "gamja-id"])
        self.assertIn("metrics=true", affected.format_ci_scope(scope))
        # A bench change runs the metrics unit, but does not invent a Rust/E2E edge.
        metrics = self.scope("apps/bench/src/main.rs")
        self.assertEqual(metrics["packages"], ["bench"])
        self.assertEqual(metrics["fixed_units"], ["metrics"])
        self.assertTrue(metrics["metrics_hotpath"])
        self.assertEqual(metrics["metrics_binaries"], [])

    def test_msa_spawn_edges_follow_transitive_cargo_reverse_closure(self) -> None:
        metadata = _metadata()
        next(p for p in metadata["packages"] if p["name"] == "gamja-agent")["dependencies"] = [{"name": "mid"}]
        scope = affected.ci_scope(["crates/core/src/lib.rs"], metadata)
        self.assertEqual(scope["packages"], ["core", "gamja-agent", "leaf", "mid"])
        self.assertEqual(scope["test_packages"], ["core", "gamja", "gamja-agent", "leaf", "mid"])
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])

    def test_workspace_wide_inputs_select_the_full_workspace(self) -> None:
        for path in (*affected.WORKSPACE_TRIGGER_FILES, ".cargo/config-extra", "rust-toolchain.extra"):
            scope = self.scope("apps/leaf/src/main.rs", path)
            self.assertTrue(scope["full"], path)
            self.assertEqual(scope["packages"], sorted(GRAPH), path)
            self.assertEqual(scope["fixed_units"], ["deploy", "metrics"], path)
            self.assertIn("clippy_scope=--workspace", affected.format_ci_scope(scope))
        main = affected.ci_scope([], _metadata(), full=True)
        self.assertEqual(main["packages"], sorted(GRAPH))
        self.assertEqual(main["build_packages"], sorted(GRAPH))
        self.assertEqual(main["clippy_packages"], sorted(GRAPH))
        self.assertEqual(main["fixed_units"], ["deploy", "metrics"])
        for gate in ("full", "lint", "console", "web", "smoke"):
            self.assertTrue(main[gate], gate)
        self.assertEqual(self.scope("crates/tool/Cargo.toml")["packages"], ["tool"])

    def test_fixed_unit_own_inputs_select_only_their_consumers(self) -> None:
        for path, expected, expected_pkgs in (
            ("scripts/ci/deploy.py", ["deploy", "metrics"], ["contracts"]),
            ("scripts/ci/deploy_edge.py", ["deploy"], ["contracts"]),
            ("scripts/ci/metrics.py", ["metrics"], []),
            ("scripts/ci/test_metrics.py", ["metrics"], []),
        ):
            scope = self.scope(path)
            self.assertFalse(scope["full"], path)
            self.assertEqual(scope["packages"], expected_pkgs, path)
            self.assertEqual(scope["test_packages"], expected_pkgs, path)
            self.assertEqual(scope["fixed_units"], expected, path)
            binaries = affected.REQUIRED_BINARIES if "deploy" in expected else ()
            owners = {affected.BINARY_PACKAGES[b] for b in binaries}
            self.assertEqual(scope["build_packages"], sorted(set(expected_pkgs) | (owners & GRAPH.keys())), path)
            self.assertEqual(scope["deploy_binaries"], sorted(binaries), path)
            self.assertEqual(scope["metrics_binaries"], [], path)
            self.assertFalse(scope["metrics_hotpath"], path)
            outputs = affected.format_ci_scope(scope)
            self.assertIn("active=true", outputs, path)
            self.assertIn("build=true", outputs, path)

    def test_unknown_path_selects_full_scope(self) -> None:
        self.assertTrue(self.scope("mystery/new_input.json")["full"])
        # Deleted or moved crates no longer in metadata must fail safe.
        self.assertTrue(self.scope("crates/removed/src/lib.rs")["full"])

    def test_deploy_inputs_preserve_contract_checks_without_reverse_closure(self) -> None:
        cases = [
            ("deploy/helm/templates/ingress.yaml", ["contracts", "id-vault"], ["deploy"]),
            ("deploy/helm/charts/agent/values.yaml", ["contracts"], ["deploy"]),
            ("deploy/docker/compose.yaml", ["contracts"], ["deploy"]),
            ("scripts/ci/deploy.py", ["contracts"], ["deploy", "metrics"]),
            ("scripts/ci/seccomp_profile.py", [], ["deploy"]),
        ]
        for path, expected_pkgs, expected_units in cases:
            scope = self.scope(path)
            self.assertFalse(scope["full"], path)
            self.assertEqual(scope["packages"], expected_pkgs, path)
            self.assertEqual(scope["clippy_packages"], [], path)
            self.assertEqual(scope["fixed_units"], expected_units, path)
            self.assertEqual(scope["test_packages"], expected_pkgs, path)
            owners = set(affected.BINARY_PACKAGES.values()) & GRAPH.keys()
            self.assertEqual(scope["build_packages"], sorted(set(expected_pkgs) | owners), path)
            self.assertEqual(scope["deploy_binaries"], sorted(affected.REQUIRED_BINARIES), path)
            self.assertEqual(scope["metrics_binaries"], [], path)
            smoke = not path.startswith("deploy/helm/")
            self.assertEqual(scope["smoke"], smoke, path)
            self.assertEqual(scope["lint"], smoke, path)
            self.assertFalse(scope["console"], path)
            self.assertFalse(scope["web"], path)
            outputs = affected.format_ci_scope(scope)
            metrics_flag = f"metrics={'true' if 'metrics' in expected_units else 'false'}"
            for output in ("active=true", f"lint={str(smoke).lower()}", "clippy_scope=", "build=true", metrics_flag, f"smoke={str(smoke).lower()}"):
                self.assertIn(output, outputs, path)

    def test_helm_and_rust_change_keep_metrics_scoped_to_rust(self) -> None:
        scope = self.scope("deploy/helm/templates/ingress.yaml", "apps/gw-sqs/src/main.rs")
        self.assertEqual(scope["deploy_binaries"], sorted(affected.REQUIRED_BINARIES))
        self.assertEqual(scope["metrics_binaries"], ["gamja-gw-sqs"])
        self.assertEqual(scope["clippy_packages"], ["gamja-gw-sqs"])
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])

    def test_smoke_script_preserves_contracts_without_deploy_binaries(self) -> None:
        scope = self.scope("scripts/ci/smoke_edge.sh")
        self.assertFalse(scope["full"])
        self.assertEqual(scope["packages"], ["contracts"])
        self.assertEqual(scope["build_packages"], ["contracts"])
        self.assertEqual(scope["clippy_packages"], [])
        self.assertEqual(scope["fixed_units"], [])
        self.assertTrue(scope["smoke"])
        self.assertTrue(scope["lint"])
        self.assertFalse(scope["console"])
        self.assertFalse(scope["web"])
        outputs = affected.format_ci_scope(scope)
        for output in ("active=true", "lint=true", "clippy_scope=", "build=true", "metrics=false", "smoke=true"):
            self.assertIn(output, outputs)

    def test_missing_runtime_test_owner_fails_closed(self) -> None:
        for missing_pkg, path in (
            ("contracts", "deploy/docker/compose.yaml"),
            ("id-vault", "deploy/helm/templates/ingress.yaml"),
            ("contracts", "scripts/ci/deploy.py"),
            ("contracts", "scripts/ci/smoke_edge.sh"),
        ):
            metadata = _metadata()
            metadata["packages"] = [p for p in metadata["packages"] if p["name"] != missing_pkg]
            metadata["workspace_members"] = [p["id"] for p in metadata["packages"]]
            scope = affected.ci_scope([path], metadata)
            self.assertTrue(scope["full"], (missing_pkg, path))

    def test_local_non_ci_deploy_and_smoke_select_runtime_tests_without_reverse_closure(self) -> None:
        for path, expected in (
            ("deploy/helm/templates/ingress.yaml", ["contracts", "id-vault"]),
            ("scripts/ci/deploy.py", ["contracts"]),
            ("scripts/ci/smoke_edge.sh", ["contracts"]),
            ("scripts/ci/seccomp_profile.py", []),
        ):
            fallback, direct, affected_pkgs, _all_names = affected.compute_affected(
                [path], _metadata(), changed_only=False,
            )
            self.assertFalse(fallback, path)
            self.assertEqual(direct, expected, path)
            self.assertEqual(affected_pkgs, expected, path)

    def test_owner_table_deploy_and_smoke_scopes_validate_against_real_workspace_plan(self) -> None:
        metadata = affected.load_workspace_metadata()
        workspace_pkgs = affected.workspace_names(metadata)
        for path, owner in affected.NON_RUST_PACKAGE_INPUTS.items():
            for pkg in (*owner.packages, *owner.runtime_tests):
                self.assertIn(pkg, workspace_pkgs, path)
        timings = pipeline.load_timings()
        for path, expected_pkgs, expected_fixed in (
            ("deploy/helm/templates/ingress.yaml", ["contracts", "id-vault"], ["deploy"]),
            ("deploy/docker/compose.yaml", ["contracts"], ["deploy"]),
            ("scripts/ci/deploy.py", ["contracts"], ["deploy", "metrics"]),
            ("scripts/ci/seccomp_profile.py", [], ["deploy"]),
            ("scripts/ci/smoke_edge.sh", ["contracts"], []),
        ):
            scope = affected.ci_scope([path], metadata)
            self.assertFalse(scope["full"], path)
            self.assertEqual(scope["packages"], expected_pkgs, path)
            self.assertEqual(scope["fixed_units"], expected_fixed, path)
            self.assertEqual(scope["clippy_packages"], [], path)
            if "deploy" in expected_fixed:
                expected_build = set(expected_pkgs) | set(affected.BINARY_PACKAGES.values())
                expected_build.add(affected.WORKSPACE_HACK_PACKAGE)
                self.assertEqual(scope["build_packages"], sorted(expected_build), path)
            scoped = pipeline.scoped_timings(timings, scope)
            plan = pipeline.plan_test_jobs(scoped)
            errs = pipeline.verify_partitions(
                plan, set(scope["packages"]), scoped, max_spread=1.0, fixed_units=set(scope["fixed_units"]),
            )
            self.assertEqual(errs, [], (path, errs))

    def test_declared_standalone_inputs_are_inactive(self) -> None:
        for path in ("apps/website/app/page.tsx", "apps/website/package-lock.json",
                     "examples/rag/python/demo.py", "examples/rag/ts/package.json"):
            scope = self.scope(path)
            self.assertFalse(scope["full"], path)
            self.assertEqual(scope["packages"], [], path)
            self.assertEqual(scope["build_packages"], [], path)
            self.assertEqual(scope["fixed_units"], [], path)
            self.assertIn("active=false", affected.format_ci_scope(scope), path)
        self.assertTrue(self.scope("apps/website-other/app/page.tsx")["full"])
        self.assertTrue(self.scope("examples-other/rag/demo.py")["full"])

    def test_driver_inputs_select_csi_and_its_spawn_consumers(self) -> None:
        scope = self.scope("drivers/block/map.c")
        self.assertFalse(scope["full"])
        self.assertEqual(scope["packages"], ["gamja-csi"])
        self.assertEqual(scope["clippy_packages"], ["gamja-csi"])
        self.assertEqual(scope["test_packages"], ["gamja-csi"])
        self.assertEqual(scope["deploy_binaries"], ["gamja-csi"])
        self.assertEqual(scope["metrics_binaries"], ["gamja-csi"])
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])

    def test_docs_only_has_empty_scope(self) -> None:
        scope = self.scope("README.md", "docs/README.md", "scripts/ci/README.md")
        self.assertFalse(scope["full"])
        self.assertEqual(scope["packages"], [])
        self.assertEqual(scope["build_packages"], [])
        self.assertEqual(scope["fixed_units"], [])
        outputs = affected.format_ci_scope(scope)
        for line in ("clippy_scope=", "active=false", "lint=false", "build=false", "web=false", "metrics=false",
                     "console=false", "smoke=false"):
            self.assertIn(line, outputs)

    def test_console_audit_script_change_runs_the_audit(self) -> None:
        scope = self.scope(affected.CONSOLE_AUDIT_SCRIPT)
        self.assertEqual(scope["packages"], [])
        self.assertTrue(scope["console"])
        self.assertTrue(scope["lint"])
        self.assertIn("active=true", affected.format_ci_scope(scope))
        self.assertIn("lint=true", affected.format_ci_scope(scope))
        mapped = self.scope("docs/openapi/gamja-console.yaml")
        self.assertIn("gamja-console", mapped["packages"])

    def test_console_web_only_diff_narrows_to_web_and_dashboard_tests(self) -> None:
        scope = self.scope("crates/dashboard/web/src/views/user/BucketsView.tsx")
        self.assertFalse(scope["full"])
        self.assertEqual(scope["packages"], ["dashboard"])
        self.assertEqual(scope["clippy_packages"], [])
        self.assertEqual(scope["build_packages"], ["dashboard"])
        self.assertEqual(scope["fixed_units"], [])
        self.assertFalse(scope["lint"])
        self.assertFalse(scope["console"])
        self.assertTrue(scope["web"])
        self.assertFalse(scope["smoke"])
        outputs = affected.format_ci_scope(scope)
        for line in (
            "clippy_scope=",
            "active=true",
            "lint=false",
            "build=true",
            "metrics=false",
            "console=false",
            "web=true",
            "smoke=false",
        ):
            self.assertIn(line, outputs)

    def test_console_web_plus_dashboard_rust_diff_keeps_full_closure(self) -> None:
        for rust_path in (
            "crates/dashboard/src/lib.rs",
            "crates/dashboard/build.rs",
            "crates/dashboard/ui/favicon.svg",
        ):
            scope = self.scope("crates/dashboard/web/src/App.tsx", rust_path)
            self.assertFalse(scope["full"], rust_path)
            self.assertEqual(scope["packages"], ["dashboard", "gamja-console"], rust_path)
            self.assertEqual(scope["test_packages"], ["dashboard", "gamja", "gamja-console"], rust_path)
            self.assertEqual(scope["clippy_packages"], ["dashboard", "gamja-console"], rust_path)
            self.assertEqual(
                scope["build_packages"],
                ["dashboard", "gamja", "gamja-agent", "gamja-console", "gamja-id"],
                rust_path,
            )
            self.assertEqual(scope["fixed_units"], ["deploy", "metrics"], rust_path)
            self.assertTrue(scope["lint"], rust_path)
            self.assertTrue(scope["console"], rust_path)
            self.assertTrue(scope["web"], rust_path)
            outputs = affected.format_ci_scope(scope)
            self.assertIn("clippy_scope=-p dashboard -p gamja-console", outputs, rust_path)
            self.assertIn("lint=true", outputs, rust_path)
            self.assertIn("metrics=true", outputs, rust_path)

    def test_local_non_ci_web_only_diff_preserves_dashboard_selection(self) -> None:
        changed = ["crates/dashboard/web/src/views/user/BucketsView.tsx"]
        fallback, direct, affected_pkgs, _all_names = affected.compute_affected(
            changed, _metadata(), changed_only=False,
        )
        self.assertFalse(fallback)
        self.assertEqual(direct, ["dashboard"])
        self.assertEqual(affected_pkgs, ["dashboard", "gamja-console"])

        fallback_only, direct_only, affected_only, _all_names = affected.compute_affected(
            changed, _metadata(), changed_only=True,
        )
        self.assertFalse(fallback_only)
        self.assertEqual(direct_only, ["dashboard"])
        self.assertEqual(affected_only, ["dashboard"])

    def test_workspace_hack_unifies_narrowed_scopes_without_adding_test_units(self) -> None:
        metadata = _metadata()
        metadata["packages"].append(
            {
                "id": "workspace-hack 0.1.0",
                "name": "workspace-hack",
                "manifest_path": f"{ROOT}/crates/workspace-hack/Cargo.toml",
                "dependencies": [],
            }
        )
        metadata["workspace_members"].append("workspace-hack 0.1.0")

        web_only = affected.ci_scope(["crates/dashboard/web/src/App.tsx"], metadata)
        self.assertFalse(web_only["full"])
        self.assertEqual(web_only["packages"], ["dashboard"])
        self.assertEqual(web_only["build_packages"], ["dashboard", "workspace-hack"])
        self.assertEqual(web_only["clippy_packages"], [])

        leaf = affected.ci_scope(["apps/leaf/src/main.rs"], metadata)
        self.assertFalse(leaf["full"])
        self.assertEqual(leaf["packages"], ["leaf"])
        self.assertEqual(leaf["build_packages"], ["leaf", "workspace-hack"])
        self.assertEqual(leaf["clippy_packages"], ["leaf", "workspace-hack"])
        self.assertIn("clippy_scope=-p leaf -p workspace-hack", affected.format_ci_scope(leaf))

        full = affected.ci_scope([], metadata, full=True)
        self.assertTrue(full["full"])
        self.assertNotIn("workspace-hack", full["packages"])
        self.assertIn("workspace-hack", full["build_packages"])
        self.assertIn("clippy_scope=--workspace", affected.format_ci_scope(full))

        docs = affected.ci_scope(["README.md"], metadata)
        self.assertEqual(docs["build_packages"], [])
        self.assertEqual(docs["clippy_packages"], [])

        for trigger in (
            "crates/workspace-hack/Cargo.toml",
            "crates/workspace-hack/build.rs",
            "crates/workspace-hack/src/lib.rs",
            "crates/workspace-hack/src/new_module.rs",
            "scripts/ci/workspace_hack.py",
        ):
            triggered = affected.ci_scope([trigger], metadata)
            self.assertTrue(triggered["full"], trigger)
            self.assertEqual(triggered["packages"], sorted(GRAPH), trigger)
            self.assertEqual(triggered["test_packages"], sorted(GRAPH), trigger)
            self.assertIn("workspace-hack", triggered["build_packages"], trigger)
            for output in ("clippy_scope=--workspace", "lint=true", "build=true"):
                self.assertIn(output, affected.format_ci_scope(triggered), trigger)


class RealWorkspaceScopeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.metadata = affected.load_workspace_metadata()

    def cargo_closure(self, package: str) -> set[str]:
        # Independent fixed-point proof using the actual Cargo dependency declarations.
        result = {package}
        while True:
            expanded = result | {
                pkg["name"] for pkg in self.metadata["packages"]
                if any(dep["name"] in result for dep in pkg["dependencies"])
            }
            if expanded == result:
                return result
            result = expanded

    def assert_exact_closure_and_build(self, path: str, package: str) -> dict:
        scope = affected.ci_scope([path], self.metadata)
        closure = self.cargo_closure(package)
        expected_clippy = closure | {affected.WORKSPACE_HACK_PACKAGE}
        self.assertFalse(scope["full"])
        self.assertEqual(set(scope["packages"]), closure)
        self.assertEqual(set(scope["clippy_packages"]), expected_clippy)
        binaries = sorted(b for b, owner in affected.BINARY_PACKAGES.items() if owner in closure)
        self.assertEqual(scope["deploy_binaries"], binaries)
        self.assertEqual(scope["metrics_binaries"], binaries)
        self.assertEqual(scope["metrics_hotpath"], "bench" in closure)
        selected = set(scope["test_packages"])
        extra = {
            affected.BINARY_PACKAGES[binary]
            for consumer in selected for binary in affected.SPAWN_BINARIES.get(consumer, ())
        }
        self.assertEqual(set(scope["build_packages"]), selected | extra | {affected.WORKSPACE_HACK_PACKAGE})
        self.assertIn(
            "clippy_scope=" + " ".join(f"-p {name}" for name in sorted(expected_clippy)),
            affected.format_ci_scope(scope),
        )
        return scope

    def test_leaf_sqs_gateway_neither_spawns_cli_nor_builds_bench(self) -> None:
        scope = self.assert_exact_closure_and_build("apps/gw-sqs/src/main.rs", "gamja-gw-sqs")
        for key in ("packages", "test_packages", "deploy_binaries", "metrics_binaries"):
            self.assertEqual(scope[key], ["gamja-gw-sqs"], key)
        self.assertEqual(scope["build_packages"], ["gamja-gw-sqs", affected.WORKSPACE_HACK_PACKAGE])
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertFalse(scope["metrics_hotpath"])

    def test_sqs_engine_reaches_agent_and_bench_then_spawns_cli_tests_only(self) -> None:
        scope = self.assert_exact_closure_and_build("crates/sqs/src/lib.rs", "sqs")
        self.assertTrue({"sqs", "gamja-agent", "bench"} <= set(scope["packages"]))
        self.assertNotIn("gamja", scope["packages"])
        self.assertNotIn("gamja-gw-sqs", scope["build_packages"])
        self.assertEqual(set(scope["test_packages"]), set(scope["packages"]) | {"gamja"})
        self.assertTrue(scope["metrics_hotpath"])

    def test_s3_reaches_cli_tests_and_exact_spawn_inputs(self) -> None:
        scope = self.assert_exact_closure_and_build("crates/s3/src/lib.rs", "s3")
        self.assertIn("gamja", scope["test_packages"])
        self.assertTrue(set(affected.spawn_build_packages({"gamja"})) <= set(scope["build_packages"]))
        self.assertNotIn("gamja", scope["clippy_packages"])

    def test_contracts_reaches_every_real_reverse_dependent(self) -> None:
        self.assert_exact_closure_and_build("crates/contracts/src/lib.rs", "contracts")

    def test_main_keeps_full_scope(self) -> None:
        scope = affected.ci_scope([], self.metadata, full=True)
        all_packages = sorted(p["name"] for p in self.metadata["packages"])
        testable_packages = [p for p in all_packages if p != affected.WORKSPACE_HACK_PACKAGE]
        for key in ("packages", "clippy_packages", "test_packages"):
            self.assertEqual(scope[key], testable_packages, key)
        self.assertEqual(scope["build_packages"], all_packages, "build_packages")
        self.assertEqual(scope["deploy_binaries"], sorted(affected.REQUIRED_BINARIES))
        self.assertEqual(scope["metrics_binaries"], sorted(affected.REQUIRED_BINARIES))
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertTrue(scope["metrics_hotpath"])
        self.assertIn("clippy_scope=--workspace", affected.format_ci_scope(scope))


# These are the only dynamic forwarding helpers. Each accepts the binary name in its
# first parameter and forwards that very parameter unchanged; its callers are scanned too.
FORWARDS = {"run_bin_ok": "sibling_bin", "spawn_svc": "sibling_bin", "spawn_console": "spawn_svc"}
SPAWN_CALLEES = frozenset(("sibling_bin", *FORWARDS))
LITERAL_BINARY = re.compile(r'"([a-z0-9-]+)"')


class _Token(NamedTuple):
    kind: str
    text: str
    line: int


class _FunctionDef(NamedTuple):
    name: str
    params: tuple[_Token, ...]
    body_start: int
    body_end: int


def _tokenize_rust(source: str, path: pathlib.Path) -> list[_Token]:
    tokens: list[_Token] = []
    i = 0
    n = len(source)
    line = 1
    while i < n:
        ch = source[i]
        if ch.isspace():
            if ch == "\n":
                line += 1
            i += 1
            continue
        if source.startswith("//", i):
            nl = source.find("\n", i + 2)
            i = n if nl == -1 else nl
            continue
        if source.startswith("/*", i):
            start_line = line
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        line += 1
                    i += 1
            if depth != 0:
                raise AssertionError(f"{path}:{start_line}: unclosed block comment")
            continue
        # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = 2 if source[i:i + 2] in ("br", "cr") else (1 if ch == "r" else 0)
        if raw_prefix:
            j = i + raw_prefix
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                start_line = line
                hashes = j - (i + raw_prefix)
                closing = '"' + "#" * hashes
                end = source.find(closing, j + 1)
                if end == -1:
                    raise AssertionError(f"{path}:{start_line}: unclosed raw string literal")
                end += len(closing)
                line += source.count("\n", i, end)
                tokens.append(_Token("string", source[i:end], start_line))
                i = end
                continue
        # Quoted string literals: "...", b"...", c"..."
        if ch == '"' or source[i:i + 2] in ('b"', 'c"'):
            start = i
            start_line = line
            i += 1 if ch == '"' else 2
            while i < n:
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        line += 1
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    if source[i] == "\n":
                        line += 1
                    i += 1
            else:
                raise AssertionError(f"{path}:{start_line}: unclosed string literal")
            tokens.append(_Token("string", source[start:i], start_line))
            continue
        # Byte char literal: b'...'
        if source[i:i + 2] == "b'":
            start = i
            start_line = line
            i += 2
            if i < n and source[i] == "\\":
                i += 2
            while i < n and source[i] != "'":
                if source[i] == "\n":
                    raise AssertionError(f"{path}:{start_line}: unclosed byte literal")
                i += 1
            if i >= n:
                raise AssertionError(f"{path}:{start_line}: unclosed byte literal")
            i += 1
            tokens.append(_Token("char", source[start:i], start_line))
            continue
        # Char literal vs lifetime: 'a', '\n', '\u{...}', 'static
        if ch == "'":
            start = i
            start_line = line
            if i + 1 < n and source[i + 1] == "\\":
                i += 3
                while i < n and source[i] != "'":
                    if source[i] == "\n":
                        raise AssertionError(f"{path}:{start_line}: unclosed char literal")
                    i += 1
                if i >= n:
                    raise AssertionError(f"{path}:{start_line}: unclosed char literal")
                i += 1
                tokens.append(_Token("char", source[start:i], start_line))
                continue
            if i + 2 < n and source[i + 2] == "'":
                tokens.append(_Token("char", source[i:i + 3], start_line))
                i += 3
                continue
            i += 1
            if source.startswith("r#", i):
                i += 2
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append(_Token("lifetime", source[start:i], start_line))
            continue
        # Raw identifier: r#ident (matches ident names like r#bin / r#sibling_bin, never keywords like fn)
        if source.startswith("r#", i) and i + 2 < n and (source[i + 2].isalpha() or source[i + 2] == "_"):
            start = i + 2
            j = start + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(_Token("raw_ident", source[start:j], line))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(_Token("ident", source[i:j], line))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(_Token("number", source[i:j], line))
            i = j
            continue
        if source[i:i + 2] in ("::", "->"):
            tokens.append(_Token("punct", source[i:i + 2], line))
            i += 2
            continue
        tokens.append(_Token("punct", ch, line))
        i += 1
    return tokens


def _find_matching(tokens: list[_Token], open_idx: int, open_ch: str, close_ch: str) -> int | None:
    depth = 0
    for j in range(open_idx, len(tokens)):
        if tokens[j].kind == "punct":
            if tokens[j].text == open_ch:
                depth += 1
            elif tokens[j].text == close_ch:
                depth -= 1
                if depth == 0:
                    return j
    return None


def _parse_functions(tokens: list[_Token]) -> list[_FunctionDef]:
    functions: list[_FunctionDef] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.kind != "ident" or tok.text != "fn":
            continue
        if i + 1 >= n or tokens[i + 1].kind not in ("ident", "raw_ident"):
            continue
        name = tokens[i + 1].text
        j = i + 2
        if j < n and tokens[j].kind == "punct" and tokens[j].text == "<":
            close_gen = _find_matching(tokens, j, "<", ">")
            if close_gen is None:
                continue
            j = close_gen + 1
        if j >= n or tokens[j].kind != "punct" or tokens[j].text != "(":
            continue
        params_end = _find_matching(tokens, j, "(", ")")
        if params_end is None:
            continue
        params = tuple(tokens[j + 1:params_end])
        k = params_end + 1
        paren_depth = 0
        bracket_depth = 0
        body_start: int | None = None
        while k < n:
            t = tokens[k]
            if t.kind == "punct":
                if t.text == "(":
                    paren_depth += 1
                elif t.text == ")":
                    paren_depth -= 1
                elif t.text == "[":
                    bracket_depth += 1
                elif t.text == "]":
                    bracket_depth -= 1
                elif paren_depth == 0 and bracket_depth == 0:
                    if t.text == "{":
                        body_start = k
                        break
                    if t.text == ";":
                        break
            k += 1
        if body_start is None:
            continue
        body_end = _find_matching(tokens, body_start, "{", "}")
        if body_end is None:
            continue
        functions.append(_FunctionDef(name=name, params=params, body_start=body_start, body_end=body_end))
    return functions


def _first_param_is_immutable_bin_str(params: tuple[_Token, ...]) -> bool:
    first: list[_Token] = []
    depth = 0
    for tok in params:
        if tok.kind == "punct":
            if tok.text in ("(", "[", "{", "<"):
                depth += 1
            elif tok.text in (")", "]", "}", ">"):
                depth -= 1
            elif tok.text == "," and depth == 0:
                break
        first.append(tok)
    if len(first) == 4:
        return (
            first[0].kind in ("ident", "raw_ident") and first[0].text == "bin"
            and first[1].kind == "punct" and first[1].text == ":"
            and first[2].kind == "punct" and first[2].text == "&"
            and first[3].kind == "ident" and first[3].text == "str"
        )
    if len(first) == 5:
        return (
            first[0].kind in ("ident", "raw_ident") and first[0].text == "bin"
            and first[1].kind == "punct" and first[1].text == ":"
            and first[2].kind == "punct" and first[2].text == "&"
            and first[3].kind == "lifetime"
            and first[4].kind == "ident" and first[4].text == "str"
        )
    return False


def _extract_first_arg(tokens: list[_Token], open_paren: int) -> list[_Token]:
    arg: list[_Token] = []
    depth = 0
    for j in range(open_paren + 1, len(tokens)):
        tok = tokens[j]
        if tok.kind == "punct":
            if tok.text in ("(", "[", "{"):
                depth += 1
            elif tok.text in (")", "]", "}"):
                if depth == 0:
                    break
                depth -= 1
            elif tok.text == "," and depth == 0:
                break
        arg.append(tok)
    return arg


def _forwards_unchanged_bin(
    functions: list[_FunctionDef],
    tokens: list[_Token],
    call_idx: int,
    callee: str,
) -> str | None:
    enclosing = [fn for fn in functions if fn.body_start < call_idx < fn.body_end]
    if not enclosing:
        return None
    caller = max(enclosing, key=lambda fn: fn.body_start)
    if FORWARDS.get(caller.name) != callee:
        return None
    if not _first_param_is_immutable_bin_str(caller.params):
        return None
    # Fail closed unless `bin` is provably still the unchanged immutable parameter at the call site:
    # disallow any prior mention of `bin` (shadowing, destructuring, closure capture/param, const/static),
    # any nested item/import (`fn`, `mod`, `use`), or any macro/attribute (`!`, `#`) before the call.
    for tok in tokens[caller.body_start + 1:call_idx]:
        if tok.kind in ("ident", "raw_ident") and tok.text == "bin":
            return None
        if tok.kind == "ident" and tok.text in ("use", "fn", "mod"):
            return None
        if tok.kind == "punct" and tok.text in ("!", "#"):
            return None
    return caller.name


def assert_spawn_declarations(package: str, sources: dict[pathlib.Path, str]) -> None:
    found: set[str] = set()
    forwarded: set[str] = set()
    declared = set(affected.SPAWN_BINARIES[package])
    for path, source in sources.items():
        tokens = _tokenize_rust(source, path)
        functions = _parse_functions(tokens)
        for i, tok in enumerate(tokens):
            if tok.kind not in ("ident", "raw_ident") or tok.text not in SPAWN_CALLEES:
                continue
            if i > 0 and tokens[i - 1].kind == "ident" and tokens[i - 1].text == "fn":
                continue
            if i + 1 >= len(tokens) or tokens[i + 1].kind != "punct" or tokens[i + 1].text != "(":
                continue
            callee = tok.text
            arg_tokens = _extract_first_arg(tokens, i + 1)
            location = f"{path}:{tok.line}"
            if len(arg_tokens) == 1 and arg_tokens[0].kind == "string":
                literal = LITERAL_BINARY.fullmatch(arg_tokens[0].text)
                if literal:
                    binary = literal[1]
                    if binary not in declared:
                        raise AssertionError(
                            f"{location}: undeclared spawn {binary}; declare it in affected.SPAWN_BINARIES[{package!r}]"
                        )
                    found.add(binary)
                    continue
            if len(arg_tokens) == 1 and arg_tokens[0].kind in ("ident", "raw_ident") and arg_tokens[0].text == "bin":
                caller_name = _forwards_unchanged_bin(functions, tokens, i, callee)
                if caller_name and caller_name not in forwarded:
                    forwarded.add(caller_name)
                    continue
            rendered = " ".join(t.text for t in arg_tokens)
            raise AssertionError(
                f"{location}: unresolved spawn {callee}({rendered}); declare its binary and use a literal or resolve its forwarding helper"
            )
    if declared != found:
        raise AssertionError(f"{package}: stale spawn declarations: {sorted(declared - found)}")
    if forwarded != set(FORWARDS):
        raise AssertionError(f"{package}: stale forwarding helpers: {sorted(set(FORWARDS) - forwarded)}")


class SpawnDeclarationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        metadata = affected.load_workspace_metadata()
        cls.sources = {}
        for pkg in metadata["packages"]:
            if pkg["name"] in affected.SPAWN_BINARIES:
                tests = pathlib.Path(pkg["manifest_path"]).parent / "tests"
                cls.sources[pkg["name"]] = {p: p.read_text() for p in tests.rglob("*.rs")}

    def test_spawn_table_matches_test_sources_exactly(self) -> None:
        self.assertEqual(set(self.sources), set(affected.SPAWN_BINARIES))
        for package, sources in self.sources.items():
            assert_spawn_declarations(package, sources)

    def test_guard_rejects_undeclared_literal_and_unresolved_argument(self) -> None:
        for expression, reason in (
            ('sibling_bin("gamja-gw-sqs")', "undeclared spawn gamja-gw-sqs"),
            ('Command::new(sibling_bin(name))', "unresolved spawn"),
            ('spawn_svc(dynamic_name, "svc", &[], "", addr, logs)', "unresolved spawn"),
            ('sibling_bin /* comment */ ("gamja-gw-sqs")', "undeclared spawn gamja-gw-sqs"),
            ('sibling_bin /* outer /* inner */ */ (name)', "unresolved spawn"),
            ('sibling_bin // comment\n (name)', "unresolved spawn"),
            ('spawn_svc /* comment */ (/* arg */ dynamic_name, "svc")', "unresolved spawn"),
            ('r#sibling_bin("gamja-gw-sqs")', "undeclared spawn gamja-gw-sqs"),
        ):
            with self.subTest(expression=expression):
                sources = self.sources["gamja"] | {pathlib.Path("mutation.rs"): f"fn added_test() {{ {expression}; }}"}
                with self.assertRaisesRegex(AssertionError, reason):
                    assert_spawn_declarations("gamja", sources)

    def test_guard_rejects_shadowed_or_mutated_forwarding_binding(self) -> None:
        msa_path = next(p for p in self.sources["gamja"] if p.name == "msa_e2e.rs")
        msa_src = self.sources["gamja"][msa_path]
        target = "pub(crate) fn run_bin_ok(bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {\n    let mut cmd = Command::new(sibling_bin(bin));"
        self.assertIn(target, msa_src)
        mutations = (
            (
                "let_shadow",
                'pub(crate) fn run_bin_ok(bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {\n    let bin = "gamja-gw-sqs";\n    let mut cmd = Command::new(sibling_bin(bin));',
            ),
            (
                "raw_ident_shadow",
                'pub(crate) fn run_bin_ok(bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {\n    let r#bin = "gamja-gw-sqs";\n    let mut cmd = Command::new(sibling_bin(bin));',
            ),
            (
                "mut_param_reassign",
                'pub(crate) fn run_bin_ok(mut bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {\n    bin = "gamja-gw-sqs";\n    let mut cmd = Command::new(sibling_bin(bin));',
            ),
            (
                "closure_shadow",
                'pub(crate) fn run_bin_ok(bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {\n    let _f = |bin: &str| sibling_bin(bin);\n    let mut cmd = Command::new(sibling_bin(bin));',
            ),
            (
                "macro_before_forward",
                'pub(crate) fn run_bin_ok(bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {\n    maybe_rebind!();\n    let mut cmd = Command::new(sibling_bin(bin));',
            ),
        )
        for label, replacement in mutations:
            with self.subTest(mutation=label):
                mutated = dict(self.sources["gamja"])
                mutated[msa_path] = msa_src.replace(target, replacement, 1)
                with self.assertRaisesRegex(AssertionError, "unresolved spawn"):
                    assert_spawn_declarations("gamja", mutated)

    def test_guard_ignores_commented_out_spawns_and_rejects_call_after_helper_body(self) -> None:
        # Calls outside a forwarding helper's brace-balanced body must not inherit the helper's exception.
        for label, snippet in (
            ("sibling_fn", "fn spawn_svc(bin: &str) {}\nfn other(bin: &str) { sibling_bin(bin); }\n"),
            ("trailing_item", "fn spawn_svc(bin: &str) {}\nconst _: () = { let _ = sibling_bin(bin); };\n"),
        ):
            with self.subTest(case=label):
                sources = self.sources["gamja"] | {pathlib.Path("after_helper.rs"): snippet}
                with self.assertRaisesRegex(AssertionError, "unresolved spawn"):
                    assert_spawn_declarations("gamja", sources)

        # A commented-out literal cannot satisfy a declared binary.
        commented = {
            path: src.replace('"gamja-id"', '/* "gamja-id" */ "gamja"')
            for path, src in self.sources["gamja"].items()
        }
        with self.assertRaisesRegex(AssertionError, "stale spawn declarations.*gamja-id"):
            assert_spawn_declarations("gamja", commented)


class PlanGoldenTest(unittest.TestCase):
    def test_inventory(self):
        meta = _metadata()
        # Diamond: core -> mid and tool -> leaf. The old graph also reaches bench.
        by_name = {p["name"]: p for p in meta["packages"]}
        by_name["tool"]["dependencies"] = [{"name": "core"}]
        by_name["leaf"]["dependencies"].append({"name": "tool"})
        before = json.loads(json.dumps(meta))
        next(p for p in before["packages"] if p["name"] == "bench")["dependencies"] = [{"name": "tool"}]
        inventory = set(GRAPH) | {"deploy", "metrics"}
        cases = [
            (["apps/leaf/src/main.rs"], {"leaf"}),
            (["crates/core/src/lib.rs"], {"core", "mid", "leaf", "tool"}),
            (["crates/tool/src/new_module.rs"], {"tool", "leaf"}),
            (["crates/core/tests/only.rs"], {"core"}),
            (["docs/howto.md"], set()),
            (["apps/leaf/src/old.rs", "crates/tool/src/new.rs"], {"leaf", "tool"}),
            (["crates/dashboard/web/src/index.ts", "apps/leaf/src/main.rs"], {"leaf", "dashboard"}),
            (["deploy/helm/values.yaml"], {"contracts", "deploy"}),
            (["deploy/docker/compose.yaml"], {"contracts", "deploy"}),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                plan = affected.ci_scope(paths, meta)
                self.assertEqual(plan["test_packages"] + plan["fixed_units"],
                                 sorted(expected & GRAPH.keys()) + sorted(expected - GRAPH.keys()))
                self.assertEqual(plan["excluded"], sorted(inventory - expected))
                self.assertTrue(expected <= plan["reasons"].keys())
                self.assertEqual(plan, affected.ci_scope(paths[::-1] + paths, meta))
                self.assertEqual(plan["web"], any("/web/" in p for p in paths))
                self.assertEqual(plan["deploy_checks"], [paths[0].split("/")[1]] if "deploy" in expected else [])
        removed = affected.ci_scope(["crates/tool/src/lib.rs"], meta, base_metadata=before)
        self.assertEqual(removed["test_packages"], ["bench", "leaf", "tool"])
        self.assertEqual(removed["fixed_units"], ["metrics"])
        self.assertEqual(removed["excluded"], sorted(inventory - {"bench", "leaf", "tool", "metrics"}))

    def test_two_revision_diff_and_failures(self):
        a, b = "a" * 40, "b" * 40
        meta = _metadata()
        with patch.object(affected, "load_workspace_metadata", return_value=meta), \
                patch.object(affected, "revision_metadata", return_value=meta) as graph, \
                patch.object(subprocess, "check_output") as diff:
            diff.return_value = b"apps/leaf/src/old.rs\0crates/tool/src/new.rs\0"
            plan = affected.committed_scope(a, b)
            self.assertEqual(plan["test_packages"], ["leaf", "tool"])
            self.assertEqual((plan["base_sha"], plan["head_sha"]), (a, b))
            self.assertEqual(graph.call_args_list[0].args, (a,))
            self.assertEqual(graph.call_args_list[1].args, (b,))
            self.assertEqual(diff.call_args.args[0][-3:], [a, b, "--"])
            self.assertIn("--no-renames", diff.call_args.args[0])
            graph.side_effect = ValueError("unresolved dependency")
            self.assertTrue(affected.committed_scope(a, b)["full"])
            for data in (b"", b"README.md", b"\xff\0"):
                diff.return_value = data
                self.assertTrue(affected.committed_scope(a, b)["full"])
            diff.side_effect = subprocess.CalledProcessError(1, "git")
            self.assertTrue(affected.committed_scope(a, b)["full"])
            self.assertTrue(affected.committed_scope("", b)["full"])
            self.assertTrue(affected.committed_scope(a, b, full=True)["full"])

    def test_resolved_graph(self):
        m = _metadata()
        nodes = [{"id": pkg["id"], "dependencies": []} for pkg in m["packages"]]
        m["resolve"] = {"nodes": nodes}
        nodes[1]["dependencies"] = ["missing"]
        with self.assertRaises(ValueError):
            affected.resolve_edges(m)
        nodes[1]["dependencies"] = [nodes[0]["id"]]
        affected.resolve_edges(m)
        self.assertEqual(affected.ci_scope(["crates/contracts/build.rs"], m)["test_packages"],
                         ["contracts", "core"])

    def test_spawn_smoke_and_metrics_consumers(self):
        meta = _metadata()
        scope = affected.ci_scope(["crates/sqs/src/lib.rs"], meta)
        self.assertTrue(scope["smoke"])
        self.assertEqual(scope["test_packages"], ["gamja-gw-sqs", "sqs"])
        tests = affected.ci_scope(["apps/gw-sqs/tests/new.rs"], meta)
        self.assertFalse(tests["smoke"])
        self.assertEqual(tests["deploy_binaries"], [])
        metrics = affected.ci_scope(["apps/bench/tests/ci_metrics.rs"], meta)
        self.assertTrue(metrics["metrics_hotpath"])
        self.assertEqual(metrics["fixed_units"], ["metrics"])

    def test_nightly_and_global(self):
        nightly = (affected.ROOT / ".github/workflows/nightly.yml").read_text()
        self.assertNotIn("ci-scope", nightly)
        for profile in ("heavy", "durability"):
            self.assertIn(f"--workspace --profile {profile}", nightly)
        for path in ("Cargo.lock", ".github/workflows/new.yml", ".mise.toml", "scripts/ci/dag.sh",
                     "scripts/chaos/scenarios.json", ".config/nextest.durability.filter"):
            plan = affected.ci_scope([path], _metadata())
            self.assertTrue(plan["full"], path)
            self.assertEqual(plan["excluded"], [])
            self.assertTrue(plan["fallback"])

    def test_missing_nextest_list_is_not_an_empty_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "list.json")
            with self.assertRaises(FileNotFoundError):
                pipeline.count_listed_tests(path)
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(KeyError):
                pipeline.count_listed_tests(path)
            path.write_text('{"rust-suites": {}}', encoding="utf-8")
            self.assertEqual(pipeline.count_listed_tests(path), 0)

    def test_stale_scope(self):
        with patch.dict(os.environ, CI_BASE_SHA="a", CI_HEAD_SHA="b", GITHUB_SHA="c"):
            scope = affected.ci_scope(["README.md"], _metadata())
            pipeline.verify_revision(scope)
            for key in ("base_sha", "head_sha", "revision"):
                with self.assertRaises(SystemExit):
                    pipeline.verify_revision(scope | {key: "old"})


class ConsoleDistAuditTest(unittest.TestCase):
    SCRIPT = pathlib.Path(__file__).resolve().parent / "console_binary_audit.sh"

    def _run_dist(self, dist_root: pathlib.Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.SCRIPT), "--dist", str(dist_root)],
            text=True,
            capture_output=True,
        )

    def test_clean_dist_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user" / "assets").mkdir(parents=True)
            (root / "dist-admin" / "assets").mkdir(parents=True)
            (root / "dist-user" / "assets" / "app.js").write_text(
                'export const routes = ["/console/api/user/objects/", "BucketsView"];\n',
                encoding="utf-8",
            )
            (root / "dist-admin" / "assets" / "app.js").write_text(
                'export const routes = ["/console/api/admin/", "OverviewView", "TableOverviewView"];\n',
                encoding="utf-8",
            )
            res = self._run_dist(root)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Console dist 0-byte cross-leak audit PASSED.", res.stdout)

    def test_admin_string_in_user_dist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            (root / "dist-user" / "index.js").write_text('const p = "/console/api/admin/overview";\n', encoding="utf-8")
            (root / "dist-admin" / "index.js").write_text('const p = "/console/api/admin/overview";\n', encoding="utf-8")
            res = self._run_dist(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("dist-user dist", res.stderr)
            self.assertIn("/console/api/admin/", res.stderr)

    def test_user_string_in_admin_dist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            (root / "dist-user" / "index.js").write_text('const v = "BucketsView";\n', encoding="utf-8")
            (root / "dist-admin" / "index.js").write_text('const v = "BucketsView";\n', encoding="utf-8")
            res = self._run_dist(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("dist-admin dist", res.stderr)
            self.assertIn("BucketsView", res.stderr)

    def test_missing_or_empty_dist_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            res_missing = self._run_dist(root)
            self.assertNotEqual(res_missing.returncode, 0)
            self.assertIn("dist directory missing", res_missing.stderr)

            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            res_empty = self._run_dist(root)
            self.assertNotEqual(res_empty.returncode, 0)
            self.assertIn("is empty", res_empty.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root bypasses chmod 000 permission checks")
    def test_unreadable_file_or_subdir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            user_dir = root / "dist-user"
            admin_dir = root / "dist-admin"
            user_dir.mkdir()
            admin_dir.mkdir()
            (admin_dir / "index.js").write_text('export const ok = true;\n', encoding="utf-8")

            unreadable_file = user_dir / "secret.js"
            unreadable_file.write_text('export const ok = true;\n', encoding="utf-8")
            unreadable_file.chmod(0o000)
            try:
                res_file = self._run_dist(root)
            finally:
                unreadable_file.chmod(0o644)
            self.assertNotEqual(res_file.returncode, 0)
            self.assertIn("scan failed", res_file.stderr)

            unreadable_subdir = user_dir / "locked"
            unreadable_subdir.mkdir()
            (unreadable_subdir / "chunk.js").write_text('export const ok = true;\n', encoding="utf-8")
            unreadable_subdir.chmod(0o000)
            try:
                res_dir = self._run_dist(root)
            finally:
                unreadable_subdir.chmod(0o755)
            self.assertNotEqual(res_dir.returncode, 0)
            self.assertIn("failed to enumerate files", res_dir.stderr)



if __name__ == "__main__":
    unittest.main()
