#!/usr/bin/env python3
"""Unit tests for scripts/ci/pipeline.py."""
from __future__ import annotations

import importlib.util
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import argparse
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import pipeline  # noqa: E402
import deploy  # noqa: E402

CI_YML = (pipeline.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
SMOKE_EDGE = (pipeline.REPO_ROOT / "scripts/ci/smoke_edge.sh").read_text(encoding="utf-8")
CARGO_TOML = (pipeline.REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
PIPELINE_PY = pathlib.Path(pipeline.__file__).read_text(encoding="utf-8")
CONSOLE_AUDIT = (pipeline.REPO_ROOT / "scripts/ci/console_binary_audit.sh").read_text(encoding="utf-8")


def _timings(units: dict[str, tuple[float, float]], **over: float) -> dict:
    t = {
        "job_setup_secs": 10.0,
        "archive_secs_per_mib": 0.5,
        "archive_mib": {},
        "runner_cpus": 4,
        "fixed_units": {pipeline.DEPLOY_UNIT: 10.0, pipeline.METRICS_UNIT: 8.0},
        "units": {k: {"fast": f, "durability": d} for k, (f, d) in units.items()},
    }
    t.update(over)
    return t


class DeploySelectionTests(unittest.TestCase):
    def test_subset_cli_validates_only_requested_executables_and_runs_both_renderers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            binary = root / "gamja-gw-sqs"
            binary.write_text("binary")
            binary.chmod(0o755)
            with mock.patch.dict(os.environ, {"GAMJA_BIN_DIR": tmp}), \
                    mock.patch.object(deploy, "check_helm") as helm, \
                    mock.patch.object(deploy, "check_docker") as docker:
                deploy.main(["--binaries", "gamja-gw-sqs"])
                helm.assert_called_once_with(root.resolve(), ("gamja-gw-sqs",))
                docker.assert_called_once_with(root.resolve(), ("gamja-gw-sqs",))
                with self.assertRaisesRegex(SystemExit, "gamja-agent"):
                    deploy.main(["--binaries", "gamja-agent"])
                with self.assertRaises(SystemExit):
                    deploy.main(["--binaries", "not-a-binary"])
                self.assertEqual(deploy.resolve_bin_dir(()), root.resolve())
                with self.assertRaisesRegex(SystemExit, "missing"):
                    deploy.main([])

    def test_edge_static_argv_checks_run_even_without_edge_binary(self) -> None:
        from deploy_edge import check_edge_argv
        root = pathlib.Path("/bin")
        with mock.patch("deploy_edge.subprocess.run", return_value=mock.Mock(returncode=1, stderr="invalid config")) as run:
            with self.assertRaisesRegex(SystemExit, "must pass its mounted config path"):
                check_edge_argv(root, (), "test", ["serve", "--role", "data"], {}, config="")
            with self.assertRaisesRegex(SystemExit, "argv must be"):
                check_edge_argv(root, (), "test", ["invalid"], {})
            check_edge_argv(root, (), "test", ["serve", "--role", "data", "/edge.toml"], {}, config="")
            run.assert_not_called()
            with self.assertRaisesRegex(SystemExit, "real gamja-edge rejected deployed argv"):
                check_edge_argv(root, ("gamja-edge",), "test", ["serve", "--role", "data"], {})
            run.assert_called_once()

    def test_compose_and_helm_filter_native_checks_but_not_the_render_inputs(self) -> None:
        root = pathlib.Path("/bin")
        selected = ("gamja-gw-sqs",)
        with mock.patch.object(deploy, "run") as run:
            for name in ("gamja-agent", "gamja-gw-sqs", "gamja-gw-s3"):
                deploy.check_service_env_config(root, selected, name, {"environment": {}}, "test")
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0], [str(root / "gamja-gw-sqs"), "check-config"])
        # The chart's direct caller receives the same selection, including an explicit empty list.
        spec = importlib.util.spec_from_file_location("helm_check", pipeline.REPO_ROOT / "deploy/helm/tests/check.py")
        helm = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helm)
        docs = [{"kind": "ConfigMap", "metadata": {"name": "test-config"}, "data": {
            "agent.toml": "agent", "gw-sqs.toml": "sqs", "console.toml": "console",
        }}]
        with mock.patch.object(helm, "run", return_value=mock.Mock(stdout="valid")) as run:
            helm.validate_msa_configs(root, selected, docs)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][:2], [str(root / "gamja-gw-sqs"), "check-config"])
            run.reset_mock()
            helm.validate_msa_configs(root, (), docs)
            run.assert_not_called()
        with mock.patch.object(deploy.shutil, "which", return_value="/bin/tool"), \
                mock.patch.object(deploy, "run", return_value="ok") as run, \
                mock.patch.object(deploy, "check_helm_autopilot"), \
                mock.patch.object(deploy, "check_helm_id_vault"), \
                mock.patch.object(deploy, "check_helm_function"), \
                mock.patch.object(deploy, "check_helm_edge_data"), \
                mock.patch.object(deploy, "render_helm_docs", return_value=[
                    {"kind": "ConfigMap", "data": {
                        "gw-rdb.toml": '[pg_tls]\nmode = "edge_mtls"',
                        "gw-kvstore.toml": '[tls]\nmode = "edge_mtls"',
                    }}
                ]):
            deploy.check_helm(root, selected)
            self.assertEqual(run.call_args.args[0][-2:], ["--binaries", "gamja-gw-sqs"])


def _workspace_with_member(name: str) -> dict:
    meta = pipeline.workspace_metadata(pipeline.REPO_ROOT)
    meta["workspace_members"].append(name)
    meta["packages"].append(
        {
            "name": name,
            "id": name,
            "dependencies": [],
            "manifest_path": str(
                pipeline.REPO_ROOT / "extensions" / name / "Cargo.toml"
            ),
        }
    )
    return meta


def _workspace_timings() -> dict:
    timings = pipeline.load_timings()
    pipeline.seed_packages(timings, pipeline.workspace_packages())
    return timings


class PlanTests(unittest.TestCase):
    def test_real_manifest_packs_two_jobs_within_spread_and_partitions_workspace(self) -> None:
        timings = _workspace_timings()
        plan = pipeline.plan_test_jobs(timings)
        errors = pipeline.verify_partitions(plan, pipeline.workspace_packages(), timings)
        self.assertEqual(errors, [])
        self.assertEqual(len(plan["assignments"]), pipeline.TEST_JOBS)
        self.assertLessEqual(plan["spread"], pipeline.MAX_SPREAD)

    def test_job_load_has_no_compile_term(self) -> None:
        # Test jobs run from the shared archive: setup + own archive download/extract + execution.
        timings = _timings({"gamja": (4.0, 0.0), "p0": (80.0, 0.0)}, archive_mib={"gamja": 20.0, "p0": 4.0})
        self.assertEqual(pipeline.job_load([pipeline.DEPLOY_UNIT], timings), 10 + 10)
        self.assertEqual(pipeline.job_load(["gamja", "p0"], timings), 10 + 0.5 * 24 + 1 + 20)
        self.assertEqual(pipeline.job_load([], timings), 10)

    def test_job_exec_mirrors_run_job_invocations(self) -> None:
        # Whole packages share one invocation per profile (longest tests overlap, serial seconds
        # add), each partition shard runs its own, deploy runs beside the tests on one CPU and
        # the metrics tail runs alone afterwards.
        timings = _timings({"a": (8.0, 0.0), "b": (4.0, 0.0), "big": (24.0, 0.0)})
        timings["units"]["a"]["fast_max"] = 2.5
        timings["units"]["b"]["fast_max"] = 2.0
        self.assertEqual(pipeline.job_exec(["a", "b"], timings), 3.0)
        self.assertEqual(pipeline.job_exec(["a", "b", "big:1/2"], timings), 3.0 + 3.0)
        self.assertEqual(pipeline.job_exec(["a", "b", pipeline.DEPLOY_UNIT], timings), max(12.0 / 3, 10.0))
        self.assertEqual(pipeline.job_exec(["a", pipeline.METRICS_UNIT], timings), 2.5 + 8.0)
        self.assertEqual(pipeline.unit_cost("a", timings), 2.5)

    def test_job_archive_counts_each_content_key_once(self) -> None:
        # deploy and metrics share the staged CI_BINS_DIR include; every shard of a split
        # package ships that package's binaries.
        ci_bins = pipeline.INCLUDE_KEY_PREFIX + pipeline.CI_BINS_DIR.removeprefix("target/")
        timings = _timings({"big": (1.0, 0.0)}, archive_mib={"big": 30.0, pipeline.METRICS_UNIT: 2.0, ci_bins: 50.0})
        self.assertEqual(pipeline.archive_content_keys([pipeline.DEPLOY_UNIT, pipeline.METRICS_UNIT]),
                         [pipeline.METRICS_UNIT, ci_bins])
        self.assertEqual(pipeline.job_archive_mib([pipeline.DEPLOY_UNIT, pipeline.METRICS_UNIT], timings), 52.0)
        self.assertEqual(pipeline.job_archive_mib([pipeline.DEPLOY_UNIT], timings), 50.0)
        self.assertEqual(pipeline.job_archive_mib(["big:1/2"], timings), 30.0)
        self.assertEqual(pipeline.job_archive_mib(["unmeasured"], timings), 0.0)
        self.assertEqual(pipeline.unit_weight("big:1/2", timings), 0.5 * 30 + pipeline.unit_cost("big:1/2", timings))

    def test_plan_balances_archive_download_not_only_execution(self) -> None:
        # Four equal-execution packages, two of them with heavy archives: execution-only LPT
        # can stack heavy archives on one job; the wall model must give each job one of them.
        units = {f"p{i}": (4 * 20.0, 0.0) for i in range(4)}
        heavy = {f"p{i}": 200.0 for i in range(2)}
        timings = _timings(units, archive_mib=heavy | {f"p{i}": 10.0 for i in range(2, 4)},
                           fixed_units={})
        plan = pipeline.plan_test_jobs(timings)
        for job in plan["assignments"]:
            self.assertEqual(len([u for u in job if u in heavy]), 1, plan["assignments"])
        self.assertLessEqual(plan["spread"], 0.01)
        self.assertEqual(plan["loads_secs"][0], 10 + 0.5 * 210 + 40)

    def test_shard_content_bytes_attributes_compressed_size_by_uncompressed_share(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp)
            (target / "deps").mkdir()
            (target / "deps" / "pool-1").write_bytes(b"x" * 300)
            (target / "deps" / "ci_metrics-1").write_bytes(b"x" * 100)
            (target / pipeline.CI_CARGO_PROFILE).mkdir()
            (target / pipeline.CI_CARGO_PROFILE / "pool-cli").write_bytes(b"x" * 100)
            (target / pipeline.CI_CARGO_PROFILE / "gamja-agent").write_bytes(b"x" * 400)
            binaries = {
                "rust-binaries": {
                    "pool::it": {"binary-name": "it", "package-id": "pool-id", "binary-path": str(target / "deps" / "pool-1")},
                    f"{pipeline.METRICS_PACKAGE}::{pipeline.METRICS_BINARY}": {
                        "binary-name": pipeline.METRICS_BINARY, "package-id": "bench-id",
                        "binary-path": str(target / "deps" / "ci_metrics-1"),
                    },
                },
                "rust-build-meta": {"non-test-binaries": {"pool-id": [{"name": "pool-cli", "kind": "bin", "path": f"{pipeline.CI_CARGO_PROFILE}/pool-cli"}]}},
            }
            sizes = pipeline.content_key_sizes(binaries, target, pipeline.path_bytes)
        self.assertEqual(sizes["pool"], 400)
        self.assertEqual(sizes[pipeline.METRICS_UNIT], 100)
        self.assertEqual(sizes[pipeline.INCLUDE_KEY_PREFIX + f"{pipeline.CI_CARGO_PROFILE}/gamja-agent"], 400)
        self.assertEqual(pipeline.shard_content_bytes(["pool", pipeline.METRICS_UNIT], 1000, sizes),
                         {"pool": 800, pipeline.METRICS_UNIT: 200, pipeline.INCLUDE_KEY_PREFIX + "ci-bins": 0})
        self.assertEqual(pipeline.shard_content_bytes([pipeline.DEPLOY_UNIT], 10, {}),
                         {pipeline.INCLUDE_KEY_PREFIX + "ci-bins": 0})

    def test_unit_cost_divides_test_time_by_runner_cpus_bounded_by_longest_test(self) -> None:
        timings = _timings({"a": (8.0, 4.0)})
        self.assertEqual(pipeline.unit_cost("a", timings), 2.0 + 1.0)
        timings["units"]["a"]["durability_max"] = 3.5
        self.assertEqual(pipeline.unit_cost("a", timings), 2.0 + 3.5)

    def test_units_over_threshold_split_into_partition_shards_on_distinct_jobs(self) -> None:
        units = {"big": (4 * 240.0, 0.0)} | {f"p{i}": (4 * 30.0, 0.0) for i in range(12)}
        timings = _timings(units)
        self.assertEqual(pipeline.split_count("big", timings), 2)
        self.assertEqual(pipeline.unit_partition("big:2/2"), "count:2/2")
        self.assertEqual(pipeline.unit_package("big:2/2"), "big")
        self.assertEqual(pipeline.unit_cost("big:1/2", timings), 120.0)
        plan = pipeline.plan_test_jobs(timings)
        shard_jobs = [i for i, a in enumerate(plan["assignments"]) for u in a if u.startswith("big:")]
        self.assertEqual(len(shard_jobs), 2)
        self.assertEqual(len(set(shard_jobs)), 2)
        packages = set(units)
        plan["spread"] = 0.0
        self.assertEqual(pipeline.verify_partitions(plan, packages, timings), [])

    def test_split_stops_when_one_test_dominates(self) -> None:
        timings = _timings({"slow": (400.0, 0.0)})
        timings["units"]["slow"]["fast_max"] = 100.0
        self.assertEqual(pipeline.split_count("slow", timings), 1)

    def test_verify_partitions_rejects_incomplete_shards(self) -> None:
        timings = _timings({"a": (1.0, 0.0)})
        plan = {
            "assignments": [["a:1/2", pipeline.DEPLOY_UNIT], [pipeline.METRICS_UNIT]],
            "loads_secs": [1, 1],
            "spread": 0.0,
        }
        joined = "\n".join(pipeline.verify_partitions(plan, {"a"}, timings))
        self.assertIn("not covered exactly once", joined)
        plan["assignments"][0] = ["a:1/2", "a:2/2", pipeline.DEPLOY_UNIT]
        joined = "\n".join(pipeline.verify_partitions(plan, {"a"}, timings))
        self.assertIn("more than one `shards:a`", joined)

    def test_plan_is_deterministic_and_balances_heavy_units(self) -> None:
        units = {f"p{i}": (float(40 + 4 * i), 0.0) for i in range(30)}
        timings = _timings(units)
        a = pipeline.plan_test_jobs(timings)
        b = pipeline.plan_test_jobs(timings)
        self.assertEqual(a, b)
        self.assertLessEqual(a["spread"], 0.15)

    def test_lpt_balances_skewed_heavy_tail_and_real_work_only_spread(self) -> None:
        # Skewed heavy-tail workload (one ~85s dominant unit + medium + tiny units, with a large
        # constant setup term that must not mask unit imbalance): LPT places heavy units first and
        # keeps work-only spread <= MAX_SPREAD across both shards.
        skewed_units = {
            "heavy": (4 * 85.0, 0.0),
            "med_a": (4 * 52.0, 0.0),
            "med_b": (4 * 46.0, 0.0),
            "med_c": (4 * 39.0, 0.0),
            "med_d": (4 * 34.0, 0.0),
            "med_e": (4 * 28.0, 0.0),
            "med_f": (4 * 24.0, 0.0),
        } | {f"tiny_{i:02d}": (4 * (2.0 + 0.5 * i), 0.0) for i in range(20)}
        timings = _timings(skewed_units, job_setup_secs=400.0)
        plan = pipeline.plan_test_jobs(timings)
        work_loads = [pipeline.job_exec(a, timings) for a in plan["assignments"]]
        self.assertLessEqual(plan["spread"], pipeline.MAX_SPREAD)
        self.assertLessEqual(pipeline._spread(work_loads), pipeline.MAX_SPREAD)
        self.assertEqual(sum("heavy" in a for a in plan["assignments"]), 1)

    def test_verify_partitions_rejects_missing_duplicate_and_wide_spread(self) -> None:
        timings = _timings({"a": (1.0, 0.0), "b": (1.0, 0.0)})
        plan = {
            "assignments": [["a", pipeline.DEPLOY_UNIT], ["a"]],  # no metrics unit
            "loads_secs": [100.0, 10.0],
            "spread": 0.9,
        }
        self.assertEqual(len(plan["loads_secs"]), len(plan["assignments"]))
        joined = "\n".join(pipeline.verify_partitions(plan, {"a", "b", "gamja"}, timings))
        self.assertIn("packed into both", joined)
        self.assertIn("not packed", joined)
        self.assertIn("seed-timings", joined)
        self.assertIn("exceeds", joined)
        self.assertIn("fixed units not packed", joined)

    def test_fast_and_metrics_filters_are_exact_complements(self) -> None:
        self.assertEqual(pipeline.fast_filter_expr(), f"default() - ({pipeline.METRICS_TEST_FILTER})")
        self.assertEqual(pipeline.metrics_filter_expr(), f"default() & ({pipeline.METRICS_TEST_FILTER})")

    def test_profile_expr_scopes_archive_runs_to_exact_packages(self) -> None:
        self.assertEqual(pipeline.package_filter_expr(["pool", "kv"]), "package(=kv) | package(=pool)")
        self.assertEqual(
            pipeline.profile_expr("fast", ["pool"]),
            f"(default() - ({pipeline.METRICS_TEST_FILTER})) & (package(=pool))",
        )
        self.assertEqual(pipeline.profile_expr("durability", ["pool"]), "default() & (package(=pool))")
        with self.assertRaises(ValueError):
            pipeline.package_filter_expr([])


def _built_for(plan: dict, *, hotpath: bool = True) -> dict[str, str]:
    """A synthetic build: a lib and an integration-test binary per planned package, plus the
    metrics binary next to the bench package's own binaries."""
    built: dict[str, str] = {}
    for units in plan["assignments"]:
        for unit in units:
            pkg = pipeline.unit_package(unit)
            if pkg is not None:
                built[pkg] = pkg.replace("-", "_")
                built[f"{pkg}::integration"] = "integration"
    if hotpath:
        built[f"{pipeline.METRICS_PACKAGE}::{pipeline.METRICS_BINARY}"] = pipeline.METRICS_BINARY
    return built


def _archive_like_nextest(plan: dict, built: dict[str, str], *, hotpath: bool = True) -> list[set[str]]:
    """Evaluate each job's `archive_filterset` the way nextest does for package/binary
    predicates, independently of `archive_owners`."""
    out: list[set[str]] = []
    for units in plan["assignments"]:
        expr = pipeline.archive_filterset(units, metrics_hotpath=hotpath)
        packages = set(re.findall(r"package\(=([^)]+)\)", expr))
        metrics = f"(({pipeline.METRICS_TEST_FILTER}))" in expr
        held: set[str] = set()
        for binary_id, name in built.items():
            pkg = binary_id.split("::", 1)[0]
            is_metrics = pkg == pipeline.METRICS_PACKAGE and name == pipeline.METRICS_BINARY
            if (pkg in packages and not is_metrics) or (metrics and is_metrics):
                held.add(binary_id)
        out.append(held)
    return out


class ShardArchiveTests(unittest.TestCase):
    def test_real_plan_archive_partition_equals_the_test_job_plan(self) -> None:
        plan = pipeline.plan_test_jobs(_workspace_timings())
        for units in plan["assignments"]:
            expr = pipeline.archive_filterset(units)
            planned = {pipeline.unit_package(u) for u in units} - {None}
            self.assertEqual(set(re.findall(r"package\(=([^)]+)\)", expr)), planned, units)
            self.assertEqual(f"(({pipeline.METRICS_TEST_FILTER}))" in expr, pipeline.METRICS_UNIT in units, units)
        owners = pipeline.archive_owners(plan)
        for job, units in enumerate(plan["assignments"], start=1):
            for unit in units:
                if unit != pipeline.DEPLOY_UNIT:
                    self.assertIn(job, owners[pipeline.unit_archive_key(unit)])

    def test_real_plan_lands_every_test_binary_in_exactly_one_shard(self) -> None:
        plan = pipeline.plan_test_jobs(_workspace_timings())
        self.assertFalse(any(":" in u for a in plan["assignments"] for u in a), "real plan has no split packages")
        built = _built_for(plan)
        archived = _archive_like_nextest(plan, built)
        self.assertEqual(pipeline.archive_partition_errors(plan, built, archived), [])
        for binary_id in built:
            self.assertEqual(sum(binary_id in ids for ids in archived), 1, binary_id)
        self.assertEqual(set().union(*archived), set(built))

    def test_split_package_lands_in_each_of_its_shard_jobs_once(self) -> None:
        units = {"big": (4 * 240.0, 0.0)} | {f"p{i}": (4 * 30.0, 0.0) for i in range(12)}
        plan = pipeline.plan_test_jobs(_timings(units))
        built = _built_for(plan)
        archived = _archive_like_nextest(plan, built)
        self.assertEqual(pipeline.archive_partition_errors(plan, built, archived), [])
        big_jobs = [j for j, a in enumerate(plan["assignments"], start=1) if any(u.startswith("big:") for u in a)]
        self.assertEqual(len(big_jobs), 2)
        self.assertEqual(pipeline.archive_owners(plan)["big"], big_jobs)
        self.assertEqual([j for j, ids in enumerate(archived, start=1) if "big::integration" in ids], big_jobs)
        for binary_id in built:
            if not binary_id.startswith("big"):
                self.assertEqual(sum(binary_id in ids for ids in archived), 1, binary_id)

    def test_metrics_binary_goes_with_the_metrics_unit_not_its_package(self) -> None:
        plan = {"assignments": [["bench", "a"], [pipeline.METRICS_UNIT, pipeline.DEPLOY_UNIT, "b"]]}
        built = {"bench": "bench", "bench::smoke": "smoke", "bench::ci_metrics": "ci_metrics", "a": "a", "b": "b"}
        archived = _archive_like_nextest(plan, built)
        self.assertEqual(archived[0], {"bench", "bench::smoke", "a"})
        self.assertEqual(archived[1], {"bench::ci_metrics", "b"})
        self.assertEqual(pipeline.archive_filterset([pipeline.DEPLOY_UNIT]), "none()")
        self.assertEqual(pipeline.archive_partition_errors(plan, built, archived), [])

    def test_partition_proof_rejects_missing_duplicate_stray_and_unowned_binaries(self) -> None:
        plan = {"assignments": [["a", pipeline.METRICS_UNIT], ["b", pipeline.DEPLOY_UNIT]]}
        built = {"a": "a", "b": "b", "bench::ci_metrics": "ci_metrics", "orphan": "orphan"}
        archived = [{"a"}, {"a", "ghost"}]
        joined = "\n".join(pipeline.archive_partition_errors(plan, built, archived))
        self.assertIn("`a` (a) archived in jobs [1, 2], plan runs it in [1]", joined)
        self.assertIn("`b` (b) archived in jobs [], plan runs it in [2]", joined)
        self.assertIn("`bench::ci_metrics` (metrics) archived in jobs []", joined)
        self.assertIn("`orphan` (orphan) is run by no test job", joined)
        self.assertIn("test (2) archive holds `ghost`", joined)
        self.assertIn("1 shard archives for 2", "\n".join(pipeline.archive_partition_errors(plan, built, archived[:1])))

    def test_shard_extras_follow_the_units_that_read_them(self) -> None:
        spec = pipeline.shard_archive_spec(["gamja", pipeline.DEPLOY_UNIT])
        self.assertIn("ci-bins", spec["includes"])
        self.assertEqual(set(spec["includes"]) - {"ci-bins"}, {
            f"{pipeline.CI_CARGO_PROFILE}/{binary}" for binary in pipeline.affected.SPAWN_BINARIES["gamja"]
        })
        self.assertEqual(pipeline.archive_filterset([pipeline.METRICS_UNIT], metrics_hotpath=False), "none()")
        self.assertEqual(pipeline.shard_archive_spec([pipeline.METRICS_UNIT], metrics_hotpath=False, staged=False)["includes"], [])
        self.assertNotIn(pipeline.METRICS_UNIT, pipeline.archive_owners(
            {"assignments": [[pipeline.METRICS_UNIT]]}, metrics_hotpath=False,
        ))
        self.assertEqual(spec["runtime_files"], [])
        self.assertEqual(pipeline.shard_archive_spec(["pool", "kv"]), {
            "filterset": f"((package(=kv) | package(=pool)) - ({pipeline.METRICS_TEST_FILTER}))",
            "includes": [],
            "runtime_files": [],
        })
        self.assertEqual(pipeline.shard_archive_spec(["dashboard"])["runtime_files"], sorted(pipeline.UI_DIST_DIRS))
        self.assertEqual(pipeline.shard_archive_spec(["gamja:1/2"])["includes"], pipeline.shard_archive_spec(["gamja"])["includes"])
        cfg = pipeline.archive_tool_config(["ci-bins"])
        self.assertIn('{ path = "ci-bins", relative-to = "target", on-missing = "error" }', cfg)
        self.assertIn("archive.include = [\n]", pipeline.archive_tool_config([]))

    def test_repo_nextest_config_must_not_set_archive_include(self) -> None:
        toml = (pipeline.REPO_ROOT / ".config/nextest.toml").read_text(encoding="utf-8")
        self.assertEqual(pipeline.validate_archive_config(toml), [])
        bad = toml.replace("[profile.default]\n", '[profile.default]\narchive.include = [{ path = "ci-bins" }]\n', 1)
        self.assertIn("must not set `archive.include`", "\n".join(pipeline.validate_archive_config(bad)))

    def test_shard_plan_file_is_bound_to_its_job(self) -> None:
        plan = pipeline.plan_test_jobs(_workspace_timings())
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "plan.json"
            path.write_text(json.dumps({"job": 2, "scope": pipeline.affected.ci_scope([], pipeline.workspace_metadata()), **plan}), encoding="utf-8")
            self.assertEqual(pipeline.load_shard_plan(path, 2)["assignments"], plan["assignments"])
            with self.assertRaises(SystemExit):
                pipeline.load_shard_plan(path, 3)


class WorkflowTests(unittest.TestCase):
    def test_real_ci_yml_passes_and_expands_to_six_checks(self) -> None:
        self.assertEqual(pipeline.validate_workflow_ssot(CI_YML), [])
        counts = pipeline.expanded_job_counts(CI_YML)
        self.assertEqual(counts["test"], pipeline.TEST_JOBS)
        self.assertEqual(sum(counts.values()), pipeline.PR_JOB_CAP)

    @mock.patch.dict(os.environ, CI_BASE_SHA="a", CI_HEAD_SHA="b", GITHUB_SHA="c")
    def test_scope_graph_and_gate(self) -> None:
        metadata = pipeline.workspace_metadata(pipeline.REPO_ROOT)
        affected = pipeline.affected
        backend = "crates/vector/src/lib.rs"
        web = "crates/dashboard/web/package-lock.json"
        gate = pipeline.job_blocks(CI_YML)["test-and-deploy"]
        code = compile(textwrap.dedent(gate.split("        run: |\n")[1]), "gate", "exec")

        def verify(results):
            with mock.patch.dict(os.environ, RESULTS=json.dumps(results)):
                exec(code, {})

        for paths, main, has_web, has_build in (
            ([backend], False, False, True), ([web], False, True, True),
            ([backend, web], False, True, True), (["README.md"], False, False, False),
            (["unknown/path"], False, True, True), ([], True, True, True),
            ([affected.CONSOLE_AUDIT_SCRIPT], False, True, False),
            (["crates/dashboard/web/vite.config.ts"], False, True, True),
            (["crates/dashboard/ui/favicon.svg"], False, True, True),
        ):
            with self.subTest(paths=paths, main=main):
                scope = affected.ci_scope(paths, metadata, full=main)
                outputs = dict(line.split("=", 1) for line in affected.format_ci_scope(scope))
                outputs["compiler_cache_fingerprint"] = "f" * 64
                self.assertEqual(outputs["web"], str(has_web).lower())
                self.assertEqual(outputs["build"], str(has_build).lower())
                if paths == [web]:
                    self.assertEqual((outputs["active"], outputs["clippy_scope"]), ("true", ""))
                plan = pipeline.plan_test_jobs(pipeline.scoped_timings(pipeline.load_timings(), scope))
                active = [i for i, a in enumerate(plan["assignments"], 1) if a]
                self.assertEqual(bool(active), has_build)
                self.assertLessEqual(2 + has_web + has_build + len(active), 6)
                self.assertLessEqual(max(1, has_web + has_build, has_web + len(active)), 3)
                results = {k: {"result": "success" if v else "skipped"} for k, v in
                           dict(lint=True, web=has_web, build=has_build, test=has_build).items()}
                results["lint"]["outputs"] = outputs
                results["build"]["outputs"] = {"active_jobs": json.dumps(active, separators=(",", ":"))}
                verify(results)
                for key in ("base_sha", "head_sha", "revision"):
                    stale = outputs | {"scope": json.dumps(scope | {key: "stale"})}
                    with self.assertRaises(SystemExit):
                        verify(results | {"lint": {"result": "success", "outputs": stale}})
                for job in results:
                    for status in ("cancelled", "failure", "skipped", "success"):
                        if status != results[job]["result"]:
                            with self.assertRaises(SystemExit):
                                verify(results | {job: results[job] | {"result": status}})
                for field in ("web", "build", "scope", "lint", "active"):
                    with self.assertRaises(KeyError):
                        verify(results | {"lint": {"result": "success", "outputs":
                               {k: v for k, v in outputs.items() if k != field}}})
                with self.assertRaises(SystemExit):
                    verify(results | {"lint": {"result": "success", "outputs":
                           outputs | {"compiler_cache_fingerprint": ""}}})
                if main:
                    for source, job in (("format", "lint"), ("clippy", "lint"), ("archive", "build"),
                                        ("web", "web"), ("test (1)", "test"), ("test (2)", "test")):
                        with self.subTest(failure=source), self.assertRaises(SystemExit):
                            verify(results | {job: results[job] | {"result": "failure"}})
                if has_build:
                    for bad in ("", "[]", "[3]", "[1,1]"):
                        with self.assertRaises(SystemExit):
                            verify(results | {"build": {"result": "success", "outputs": {"active_jobs": bad}}})

    def test_check_names_cancellation_and_failure_propagation(self) -> None:
        self.assertEqual([pipeline.PR_JOBS[j] for j in pipeline.REQUIRED_GATES],
                         ["Lint (DAG + clippy)", "Test & Deploy (fast, durability, helm, compose)"])
        for group in ("github.event.pull_request.number", "github.ref", "cancel-in-progress: true"):
            self.assertIn("cancel superseded", self._errors(CI_YML.replace(group, "false", 1)))
        for token in ("if: always()", "needs: [lint, build, web, test]", "if: needs.lint.outputs.web",
                      "cargo fmt --all --check", "fail-fast: false", "actual != expected"):
            self.assertTrue(self._errors(CI_YML.replace(token, "bad", 1)), token)
        self.assertNotIn("ready-for-review", CI_YML)
        self.assertNotIn("contents: write", CI_YML)

    def test_unseen_workspace_member_is_selected_without_a_manifest_edit(self) -> None:
        name = "orchard-observer"
        meta = _workspace_with_member(name)
        scope = pipeline.affected.ci_scope([f"extensions/{name}/src/lib.rs"], meta)
        self.assertEqual(scope["test_packages"], [name])
        timings = pipeline.scoped_timings(pipeline.load_timings(), scope)
        self.assertEqual(pipeline.plan_units(timings), [name])
        self.assertEqual(sum(a.count(name) for a in pipeline.plan_test_jobs(timings)["assignments"]), 1)

    def test_replay_pr_48958016281(self) -> None:
        # Preserve the entire old wall budget, including all five setups and downloads.
        walls = [102, 185, 86, 126, 59]
        timings = _timings({}, runner_cpus=1, job_setup_secs=0, fixed_units={})
        for i, wall in enumerate(walls):
            timings["units"][str(i)] = dict(fast=wall, fast_max=wall, durability=0)
        plan = pipeline.plan_test_jobs(timings)
        self.assertEqual(plan["loads_secs"], [287, 271])
        self.assertEqual(sum(plan["loads_secs"]), 558)
        self.assertLess(plan["spread"], 0.06)
        # No scheduler gaps. Lint and build previously overlapped, web was a no-op.
        self.assertEqual(22 + max(235, 379 + max(walls) + 3, 5) + 9, 598)
        self.assertEqual(22 + 235 + 379 + max(plan["loads_secs"]) + 3, 926)
        self.assertEqual(8 + 22 + 235 + 379 + 5 + sum(walls) + 3 + 9, 1219)
        self.assertEqual(22 + 235 + 379 + sum(plan["loads_secs"]) + 3, 1197)

    def test_extra_job_or_wider_matrix_breaks_the_cap(self) -> None:
        extra = CI_YML.replace(
            "\n  test-and-deploy:\n",
            "\n  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n\n  test-and-deploy:\n",
        )
        self.assertTrue(any("cap is 6" in e for e in pipeline.validate_workflow_ssot(extra)))
        wider = CI_YML.replace(pipeline.TEST_MATRIX, "job: [1, 2, 3]")
        self.assertTrue(any("cap is 6" in e for e in pipeline.validate_workflow_ssot(wider)))

    def test_test_jobs_never_compile_rust(self) -> None:
        marker = "      - name: Run test (${{ matrix.job }}) units"
        self.assertIn(marker, CI_YML)
        for token in pipeline.COMPILE_TOKENS:
            bad = CI_YML.replace(marker, f"      - run: {token} --workspace\n{marker}")
            self.assertTrue(
                any("must not compile Rust" in e for e in pipeline.validate_workflow_ssot(bad)), token
            )
        unshared = CI_YML.replace("    needs: [build]\n", "")
        self.assertTrue(any("exactly `[build]`" in e for e in pipeline.validate_workflow_ssot(unshared)))
        no_archive = CI_YML.replace("pipeline.py build-archive", "pipeline.py plan")
        self.assertTrue(any("build-archive" in e for e in pipeline.validate_workflow_ssot(no_archive)))

    def test_each_test_job_downloads_only_its_own_shard_overlay(self) -> None:
        own = "          name: test-archive-${{ matrix.job }}\n          path: ${{ github.workspace }}"
        self.assertIn(own, CI_YML)
        for bad in ("          name: test-archive\n          path: ${{ github.workspace }}",
                    "          name: test-archive-1\n          path: ${{ github.workspace }}",
                    "          name: test-archive-${{ matrix.job }}\n          path: x"):
            self.assertIn("download artifacts exactly once", self._errors(CI_YML.replace(own, bad)))
        for job in range(1, pipeline.TEST_JOBS + 1):
            self.assertIn(f"          name: test-archive-{job}\n          path: target/ci-shards/test-{job}\n", CI_YML)
        missing = CI_YML.replace("          name: test-archive-2\n", "          name: other-3\n")
        self.assertIn("upload exactly one `test-archive-2`", self._errors(missing))
        swapped = CI_YML.replace("          path: target/ci-shards/test-1\n", "          path: target/ci-shards/test-2\n")
        self.assertIn("`test-archive-1` upload must carry exactly `path: target/ci-shards/test-1`", self._errors(swapped))
        shared = CI_YML.replace("          name: test-archive-2\n", "          name: test-archive\n")
        self.assertIn("must not upload a shared test archive (test-archive)", self._errors(shared))
        recompressed = CI_YML.replace("          compression-level: 0\n", "          compression-level: 6\n", 1)
        self.assertIn("`test-archive-1` upload must set `compression-level: 0`", self._errors(recompressed))
        omitted = CI_YML.replace("          compression-level: 0\n", "", 1)
        self.assertIn("compression-level: 0", self._errors(omitted))
        plan_before_download = CI_YML.index("pipeline.py plan --job") > CI_YML.index("name: test-archive-${{ matrix.job }}")
        self.assertTrue(plan_before_download, "the plan step reads the downloaded shard plan")
        self.assertIn("--plan-file target/ci-archive/plan.json", CI_YML)
        self.assertEqual(pipeline.PLAN_FILE, "target/ci-archive/plan.json")

    def test_ci_profile_is_debug_free_and_dev_unchanged(self) -> None:
        self.assertEqual(pipeline.validate_ci_profile(CARGO_TOML), [])
        zero_dbg = CARGO_TOML.replace('debug = "line-tables-only"', "debug = 0", 1)
        self.assertIn('debug = "line-tables-only"', "\n".join(pipeline.validate_ci_profile(zero_dbg)))
        deps_dbg = CARGO_TOML.replace("debug = false", "debug = true", 1)
        self.assertIn("debug = false", "\n".join(pipeline.validate_ci_profile(deps_dbg)))
        ci_dbg = CARGO_TOML.replace('[profile.ci]\ninherits = "dev"\ndebug = 0',
                                   '[profile.ci]\ninherits = "dev"\ndebug = 2')
        self.assertIn("debug = 0", "\n".join(pipeline.validate_ci_profile(ci_dbg)))
        release = CARGO_TOML.replace('[profile.ci]\ninherits = "dev"', '[profile.ci]\ninherits = "release"')
        self.assertIn('inherits = "dev"', "\n".join(pipeline.validate_ci_profile(release)))

    def test_build_graph_compiles_once_and_archives_are_fresh(self) -> None:
        self.assertEqual(pipeline.validate_build_commands(PIPELINE_PY, CONSOLE_AUDIT), [])
        def errs(src: str) -> str:
            return "\n".join(pipeline.validate_build_commands(src, CONSOLE_AUDIT))
        self.assertIn("exactly one compiling", errs(PIPELINE_PY.replace(
            '["cargo", "nextest", "list", *graph', '["cargo", "build", "--bins", *graph', 1)))
        self.assertIn("forbid compilation", errs(PIPELINE_PY.replace("forbid_compile=True,", "forbid_compile=False,", 1)))
        self.assertIn("same CI Cargo graph", errs(PIPELINE_PY.replace(
            '["cargo", "nextest", "archive", *graph', '["cargo", "nextest", "archive", "--workspace"', 1)))
        self.assertIn("--cargo-profile", errs(PIPELINE_PY.replace(
            '"--cargo-profile", CI_CARGO_PROFILE', '"--cargo-profile", "dev"', 1)))
        self.assertIn("console_binary_audit.sh must use the CI profile", "\n".join(
            pipeline.validate_build_commands(PIPELINE_PY, CONSOLE_AUDIT.replace(
                'cargo build --locked --profile "${CI_PROFILE}"', "cargo build --locked", 1))))
        self.assertIn("target-profile directory", "\n".join(
            pipeline.validate_build_commands(PIPELINE_PY, CONSOLE_AUDIT.replace(
                '${TARGET_DIR}/${CI_PROFILE}/${bin}', '${TARGET_DIR}/debug/${bin}'))))

    def test_compiling_jobs_install_and_verify_mold(self) -> None:
        for original, replacement in (
            (pipeline.MOLD_INSTALL_STEP, 'true'),
            (pipeline.MOLD_SHA256, "0" * 64),
            (pipeline.MOLD_CACHE_PATH, "~/.local/mold-3.0.0"),
            ("id: mold-cache", "id: other-cache"),
            ("-fuse-ld=mold", "-fuse-ld=lld"),
        ):
            self.assertIn("mold", self._errors(CI_YML.replace(original, replacement, 1)), original)
        with_apt = CI_YML.replace(
            f"run: {pipeline.MOLD_INSTALL_STEP}",
            "run: |\n          sudo apt-get install -y mold",
            1,
        )
        self.assertIn("apt-get", self._errors(with_apt))
        for job in pipeline.COMPILE_JOBS:
            install = (
                ("        if: steps.scope.outputs.lint == 'true'\n" if job == "lint" else "") +
                f"        run: {pipeline.MOLD_INSTALL_STEP}"
            )
            self.assertIn(install, CI_YML)
            miss_only = install.replace(
                " == 'true'", " == 'true' && steps.mold-cache.outputs.cache-hit != 'true'",
            )
            if job == "build":
                miss_only = "        if: steps.mold-cache.outputs.cache-hit != 'true'\n" + install
            with self.subTest(job=job):
                self.assertIn("on hits and misses", self._errors(CI_YML.replace(install, miss_only)))
                ignored_failure = install.replace("        run:", "        continue-on-error: true\n        run:")
                self.assertIn("on hits and misses", self._errors(CI_YML.replace(install, ignored_failure)))

    def test_mold_archive_digest_checked_on_cache_hit_and_miss(self) -> None:
        trusted = b"pinned release archive fixture"
        for restored in (False, True):
            for valid in (False, True):
                with self.subTest(restored=restored, valid=valid), tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    archive = root / pipeline.MOLD_ARCHIVE
                    github_path = root / "github-path"
                    data = trusted if valid else b"corrupt release archive fixture"
                    if restored:
                        archive.write_bytes(data)

                    def download(argv: list[str], *, check: bool) -> None:
                        self.assertTrue(check)
                        if argv[0] == "curl":
                            pathlib.Path(argv[-1]).write_bytes(data)

                    with mock.patch.dict(os.environ, {"RUNNER_TEMP": tmp, "GITHUB_PATH": str(github_path)}), \
                            mock.patch.object(pipeline, "MOLD_SHA256", hashlib.sha256(trusted).hexdigest()), \
                            mock.patch.object(pipeline.subprocess, "run", side_effect=download) as run:
                        if valid:
                            self.assertEqual(pipeline.main(["install-mold"]), 0)
                        else:
                            with self.assertRaisesRegex(SystemExit, "archive checksum mismatch"):
                                pipeline.main(["install-mold"])

                    commands = [call.args[0] for call in run.call_args_list]
                    if not restored:
                        self.assertEqual(commands[0], [
                            "curl", "-fsSL",
                            f"https://github.com/rui314/mold/releases/download/v{pipeline.MOLD_VERSION}/{pipeline.MOLD_ARCHIVE}",
                            "-o", str(archive),
                        ])
                        commands.pop(0)
                    if valid:
                        install = pathlib.Path(github_path.read_text().strip()).parent
                        self.assertEqual(install, root / pipeline.MOLD_RELEASE)
                        self.assertEqual(commands, [
                            ["tar", "-xzf", str(archive), "--strip-components=1", "-C", str(install),
                             f"{pipeline.MOLD_RELEASE}/bin"],
                            [str(install / "bin/mold"), "--version"],
                        ])
                    else:
                        self.assertEqual(commands, [])
                        self.assertFalse(github_path.exists())
                    self.assertEqual(archive.read_bytes(), data)

    def test_mold_install_does_not_reuse_a_preexisting_install_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            archive = root / pipeline.MOLD_ARCHIVE
            archive.write_bytes(b"trusted archive")
            (root / pipeline.MOLD_RELEASE).mkdir()
            github_path = root / "github-path"
            with mock.patch.dict(os.environ, {"RUNNER_TEMP": tmp, "GITHUB_PATH": str(github_path)}), \
                    mock.patch.object(pipeline, "MOLD_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest()), \
                    mock.patch.object(pipeline.subprocess, "run") as run:
                with self.assertRaises(FileExistsError):
                    pipeline.main(["install-mold"])
                run.assert_not_called()
                self.assertFalse(github_path.exists())

    def test_compiler_cache_summary_guard(self) -> None:
        exact = pipeline.format_compiler_cache_summary("k-exact", "k-exact", "true")
        self.assertIn("exact", exact)
        self.assertIn("k-exact", exact)
        fallback = pipeline.format_compiler_cache_summary("k-exact", "k-older", "")
        self.assertIn("fallback", fallback)
        self.assertIn("k-older", fallback)
        self.assertIn("k-exact", fallback)
        miss = pipeline.format_compiler_cache_summary("k-exact", "", "")
        self.assertIn("miss", miss)
        self.assertIn("k-exact", miss)

        self.assertIn(
            "summary",
            self._errors(CI_YML.replace(pipeline.CACHE_SUMMARY_STEP, "true", 1)),
        )
    def test_workspace_hack_regression_tests_are_in_required_lint_fanout(self) -> None:
        command = f"            {pipeline.LINT_WORKSPACE_HACK_CMD}\n"
        fetch = "          cargo fetch --locked\n"
        self.assertIn(command, CI_YML)
        for invalid in (
            CI_YML.replace(command, ""),
            CI_YML.replace(command, "            --cmd 'workspace-hack=python3 scripts/ci/workspace_hack.py --check'\n"),
            CI_YML.replace(command, "").replace(fetch, command + fetch, 1),
            CI_YML.replace(command, "").replace(
                '          python3 scripts/ci/pipeline.py parallel "${cmds[@]}"\n',
                '          python3 scripts/ci/pipeline.py parallel "${cmds[@]}"\n'
                "          python3 -m unittest scripts/ci/test_workspace_hack.py\n",
                1,
            ),
        ):
            self.assertIn("required parallel fan-out after cargo fetch", self._errors(invalid))

    def test_workflow_restores_metrics_baseline_before_run_job(self) -> None:
        self.assertEqual(pipeline.validate_workflow_ssot(CI_YML), [])
        restore = CI_YML.index("      - id: restore-metrics-baseline")
        run = CI_YML.index("      - name: Run test (${{ matrix.job }}) units from the archive")
        compare = CI_YML.index("      - id: compare-ci-metrics")
        late = CI_YML[:restore] + CI_YML[run:compare] + CI_YML[restore:run] + CI_YML[compare:]
        self.assertIn("restore the main metrics baseline before run-job", self._errors(late))
        missing = CI_YML.replace('--metrics-baseline "$RUNNER_TEMP/metrics-baseline/metrics-baseline.json"', "")
        self.assertIn("receive the restored metrics baseline path", self._errors(missing))

    def test_staged_binary_packages_have_integration_tests(self) -> None:
        metadata = pipeline.workspace_metadata()
        self.assertEqual(pipeline.validate_staged_binary_targets(metadata), [])
        owner = next(p for p in metadata["packages"] if p["name"] == "gamja-gw-s3")
        owner["targets"] = [t for t in owner["targets"] if "test" not in t["kind"]]
        self.assertIn("gamja-gw-s3", "\n".join(pipeline.validate_staged_binary_targets(metadata)))

    def test_rejects_retries_and_reusable_nesting(self) -> None:
        bad = CI_YML.replace("cargo fmt --all --check", "cargo fmt --all --check --retries 2")
        self.assertTrue(any("--retries" in e for e in pipeline.validate_workflow_ssot(bad)))
        nested = CI_YML.replace(
            "  lint:\n    name: Lint (DAG + clippy)\n",
            "  lint:\n    name: Lint (DAG + clippy)\n    uses: ./.github/workflows/x.yml\n",
        )
        self.assertTrue(any("reusable" in e for e in pipeline.validate_workflow_ssot(nested)))

    def test_required_names_and_stale_head_guard_are_pinned(self) -> None:
        renamed = CI_YML.replace("name: Lint (DAG + clippy)", "name: Lint")
        self.assertTrue(any("Lint (DAG + clippy)" in e for e in pipeline.validate_workflow_ssot(renamed)))
        unguarded = CI_YML.replace("$GITHUB_SHA", "HEAD")
        self.assertTrue(any("current main head" in e for e in pipeline.validate_workflow_ssot(unguarded)))

    def test_report_artifact_is_attempt_scoped_with_one_producer(self) -> None:
        self.assertIn(f"name: {pipeline.REPORT_ARTIFACT_YML}\n", CI_YML)
        self.assertEqual(pipeline.report_artifact_name(2, 2), "test-report-2-2")
        unscoped = CI_YML.replace(pipeline.REPORT_ARTIFACT_YML, "test-report-${{ matrix.job }}")
        self.assertTrue(any("one per attempt" in e for e in pipeline.validate_workflow_ssot(unscoped)))
        self.assertIn(f"name: {pipeline.BUILD_REPORT_ARTIFACT_YML}\n", CI_YML)

    def test_report_artifacts_outlive_reruns(self) -> None:
        short = CI_YML.replace("retention-days: 30", "retention-days: 7")
        errors = pipeline.validate_workflow_ssot(short)
        self.assertTrue(any(pipeline.REPORT_ARTIFACT_YML in e and "retention-days" in e for e in errors))
        self.assertTrue(any(pipeline.BUILD_REPORT_ARTIFACT_YML in e and "retention-days" in e for e in errors))

    def _errors(self, text: str) -> str:
        return "\n".join(pipeline.validate_workflow_ssot(text))

    def test_pr_event_cannot_save_a_compiler_cache(self) -> None:
        # (a) #976: only a `main` push writes compiler caches (sccache, incl. the smoke build's).
        guard = f"&& {pipeline.CACHE_WRITE_GUARD} && steps.sccache-cache"
        self.assertEqual(CI_YML.count(guard), 2)
        ungated = CI_YML.replace(guard, "&& steps.sccache-cache", 1)
        self.assertIn("actions/cache/save must be gated", self._errors(ungated))
        combined = CI_YML.replace(
            "        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n"
            "        with:\n          path: ${{ env.SCCACHE_DIR }}",
            "        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n"
            "        with:\n          path: ${{ env.SCCACHE_DIR }}",
            1,
        )
        self.assertNotEqual(combined, CI_YML)
        self.assertIn("not a combined actions/cache step", self._errors(combined))
        # #976 hard cut: compiler output is shared only through sccache, never a cached target dir.
        self.assertNotIn("smoke-bookworm", CI_YML)
        smoke_dirs = "            ${{ env.GAMJA_SMOKE_SCCACHE_DIR }}\n          key: "
        for mutated in (
            CI_YML.replace(smoke_dirs, "            target/smoke-bookworm\n          key: ", 1),
            CI_YML.replace(smoke_dirs, smoke_dirs.replace("\n", "\n            target/console-audit\n", 1), 1),
        ):
            self.assertNotEqual(mutated, CI_YML)
            self.assertIn("a cargo `target/` dir must not be cached", self._errors(mutated))
        gha = CI_YML.replace("      RUSTC_WRAPPER: sccache\n", '      RUSTC_WRAPPER: sccache\n      SCCACHE_GHA_ENABLED: "true"\n', 1)
        self.assertIn("SCCACHE_GHA_ENABLED", self._errors(gha))
        widened = CI_YML.replace(pipeline.CACHE_WRITE_EXPR, "${{ true }}")
        self.assertIn(f"must define `{pipeline.CACHE_WRITE_ENV}", self._errors(widened))
        rederived = CI_YML.replace(
            f"steps.metrics-ready.outputs.ready == 'true' && {pipeline.CACHE_WRITE_GUARD}",
            "steps.metrics-ready.outputs.ready == 'true' && github.ref == 'refs/heads/main'",
        )
        self.assertNotEqual(rederived, CI_YML)
        self.assertIn("instead of redefining it", self._errors(rederived))

    def test_main_rolling_key_is_the_pr_exact_restore_key(self) -> None:
        old_sha, main_sha, merge_sha = "1" * 40, "2" * 40, "3" * 40
        fingerprint = "a" * 64
        for job in pipeline.COMPILE_JOBS:
            params = (job, "Linux", "X64", fingerprint)
            old_key, old_prefix = pipeline.compiler_cache_keys(*params, old_sha)
            main_key, main_prefix = pipeline.compiler_cache_keys(*params, main_sha)
            pr_key, pr_prefix = pipeline.compiler_cache_keys(*params, merge_sha, main_sha)
            expected_prefix = f"sccache-{job}-Linux-X64-{fingerprint}-"
            self.assertEqual(main_prefix, expected_prefix)
            self.assertEqual(old_prefix, main_prefix)
            self.assertEqual(main_key, expected_prefix + main_sha)
            self.assertNotEqual(main_key, old_key)  # a main push can refresh an immutable entry
            self.assertEqual((pr_key, pr_prefix), (main_key, main_prefix))
            self.assertTrue(old_key.startswith(pr_prefix))  # same-fingerprint fallback
            other_key, _ = pipeline.compiler_cache_keys(job, "Linux", "X64", "b" * 64, main_sha)
            self.assertFalse(other_key.startswith(pr_prefix))
            # Exercise the actual workflow command for both event contexts. The workflow
            # guard (tested above) is the sole write authority; the PR command emits exactly
            # the restore key that the main action saves, never a PR merge-ref key.
            for sha, base, write in ((main_sha, "", "true"), (merge_sha, main_sha, "false")):
                with tempfile.TemporaryDirectory() as tmp:
                    output = pathlib.Path(tmp) / "output"
                    env = {
                        "GITHUB_JOB": job,
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "X64",
                        "CI_CACHE_FINGERPRINT": fingerprint,
                        "GITHUB_SHA": sha,
                        "CI_CACHE_BASE_SHA": base,
                        "CI_CACHE_WRITE": write,
                        "GITHUB_OUTPUT": str(output),
                    }
                    with mock.patch.dict(pipeline.os.environ, env, clear=True), mock.patch("builtins.print") as log:
                        self.assertEqual(pipeline.main(["compiler-cache-key"]), 0)
                    self.assertEqual(output.read_text(), f"key={main_key}\nrestore_prefix={main_prefix}\n")
                    log.assert_called_once_with(f"Compiler cache restore order: exact={main_key}, prefix={main_prefix}")
        with self.assertRaises(ValueError):
            pipeline.compiler_cache_keys("build", "Linux", "X64", "", main_sha)

    def test_compiler_cache_rejects_incompatible_restore_and_stale_save_keys(self) -> None:
        for mutation, message in (
            (CI_YML.replace("restore-keys: " + pipeline.CACHE_PREFIX_OUTPUT, "restore-keys: sccache-", 1),
             "must restore only its exact key and fingerprint prefix"),
            (CI_YML.replace("key: " + pipeline.CACHE_KEY_OUTPUT, "key: sccache-Linux-static", 1),
             "must restore only its exact key and fingerprint prefix"),
            (CI_YML.replace("key: ${{ steps.sccache-cache.outputs.cache-primary-key }}", "key: sccache-Linux-static", 1),
             "must save rolling main snapshots only on success"),
            (CI_YML.replace("success() && " + pipeline.CACHE_WRITE_GUARD,
                            "!cancelled() && " + pipeline.CACHE_WRITE_GUARD),
             "must save rolling main snapshots only on success"),
            (CI_YML.replace("CI_CACHE_BASE_SHA: ${{ github.event.pull_request.base.sha }}",
                            "CI_CACHE_BASE_SHA: ${{ github.sha }}", 1),
             "must derive and log its main compiler cache keys"),
        ):
            self.assertNotEqual(mutation, CI_YML)
            self.assertIn(message, self._errors(mutation))

    def test_compiling_jobs_share_one_compile_fingerprint(self) -> None:
        # (b) #976: lint and build must hash identically in sccache.
        wrapper = "      RUSTC_WRAPPER: sccache\n"
        self.assertEqual(CI_YML.count(wrapper), len(pipeline.COMPILE_JOBS))
        for override in (
            '      RUSTFLAGS: "-C target-cpu=native"\n',
            '      CARGO_INCREMENTAL: "1"\n',
            "      CARGO_PROFILE_DEV_DEBUG: \"0\"\n",
        ):
            diverged = CI_YML.replace(wrapper, wrapper + override, 1)
            self.assertIn("compile fingerprint lives only in the workflow `env`", self._errors(diverged), override)
        inline = CI_YML.replace("cargo fetch --locked", "export RUSTFLAGS=-g\n          cargo fetch --locked")
        self.assertIn("must not set `RUSTFLAGS`", self._errors(inline))
        dropped = CI_YML.replace('  CARGO_INCREMENTAL: "0"\n', "", 1)
        self.assertIn("compile fingerprint `CARGO_INCREMENTAL", self._errors(dropped))
        toolchain = CI_YML.replace(
            "dtolnay/rust-toolchain@263313d2989f864a2b8613f97277288638e7d8f8 # 1.99.1\n        with:\n          components: rustfmt, clippy",
            "dtolnay/rust-toolchain@0000000000000000000000000000000000000000 # 1.98.0\n        with:\n          components: clippy",
        )
        self.assertIn("exactly one Rust toolchain", self._errors(toolchain))
        unwrapped = CI_YML.replace(wrapper, "", 1)
        self.assertIn("must set `RUSTC_WRAPPER: sccache`", self._errors(unwrapped))

    def test_lint_has_no_serial_compile_tail(self) -> None:
        # #976: the console audit and Compose smoke run inside the one lint fan-out.
        tail = CI_YML.replace(
            "      - name: Show sccache statistics",
            "      - name: Console audit\n        run: bash scripts/ci/console_binary_audit.sh\n\n"
            "      - name: Show sccache statistics",
            1,
        )
        self.assertIn("console_binary_audit.sh` exactly once, inside", self._errors(tail))
        serial = CI_YML.replace("            cmds+=(--cmd 'console=bash scripts/ci/console_binary_audit.sh')\n", "")
        self.assertIn("console=bash scripts/ci/console_binary_audit.sh", self._errors(serial))

    def test_lint_clippy_and_console_follow_the_affected_scope(self) -> None:
        # #976: clippy and the console audit are gated by `affected.py ci-scope`.
        self.assertEqual(self._errors(CI_YML), "")
        for needle in (pipeline.SCOPE_PR, pipeline.SCOPE_FULL, pipeline.LINT_CLIPPY_CMD):
            self.assertIn(needle, self._errors(CI_YML.replace(needle, "true", 1)), needle)
        unscoped = CI_YML.replace("cargo clippy --locked --profile ci ${CLIPPY_SCOPE}", "cargo clippy --locked --profile ci --workspace", 1)
        self.assertNotEqual(unscoped, CI_YML)
        self.assertIn(pipeline.LINT_CLIPPY_CMD, self._errors(unscoped))
        self.assertIn(pipeline.LINT_CLIPPY_CMD, self._errors(CI_YML.replace("--profile ci", "", 1)))
        extra_build = CI_YML.replace("      - id: build-archive",
                                          "      - run: cargo build --bins\n      - id: build-archive", 1)
        self.assertIn("must compile only via build-archive", self._errors(extra_build))
        twice = CI_YML.replace(
            "            --cmd 'dag=bash scripts/ci/dag.sh'\n",
            "            --cmd 'dag=bash scripts/ci/dag.sh'\n            --cmd 'all=cargo clippy --workspace'\n",
            1,
        )
        self.assertIn("exactly one clippy", self._errors(twice))
        no_dist_scan = CI_YML.replace("bash scripts/ci/console_binary_audit.sh --dist crates/dashboard/ui", "true", 1)
        self.assertIn("console_binary_audit.sh --dist crates/dashboard/ui", self._errors(no_dist_scan))
        active_lint = CI_YML.replace("steps.scope.outputs.lint == 'true'", "steps.scope.outputs.active == 'true'", 1)
        self.assertIn("must gate on steps.scope.outputs.lint", self._errors(active_lint))

    def test_smoke_container_isolates_cargo_registry_from_host(self) -> None:
        self.assertEqual(pipeline.validate_smoke_isolation(CI_YML, SMOKE_EDGE), [])
        for bad_mount in (
            '-v "${HOME}/.cargo/registry:/usr/local/cargo/registry"',
            '-v "$HOME/.cargo/registry:/cargo-home"',
            '-v ~/.cargo/registry:/cargo-home',
            '--mount type=bind,src=${HOME}/.cargo/registry,dst=/cargo-home',
        ):
            mutated = SMOKE_EDGE.replace('-v "${CARGO_HOME_DIR}:/cargo-home"', bad_mount, 1)
            self.assertNotEqual(mutated, SMOKE_EDGE)
            errs = "\n".join(pipeline.validate_smoke_isolation(CI_YML, mutated))
            self.assertIn("must not mount host $HOME/.cargo", errs, bad_mount)
        legacy_target = SMOKE_EDGE.replace('-v "${CARGO_HOME_DIR}:/cargo-home"', '-v "${CARGO_HOME_DIR}:/usr/local/cargo/registry"', 1)
        self.assertIn("/usr/local/cargo/registry", "\n".join(pipeline.validate_smoke_isolation(CI_YML, legacy_target)))
        as_root = SMOKE_EDGE.replace('--user "$(id -u):$(id -g)" ', "", 1)
        self.assertNotEqual(as_root, SMOKE_EDGE)
        self.assertIn("must pass `--user`", "\n".join(pipeline.validate_smoke_isolation(CI_YML, as_root)))
        inherited_flags = SMOKE_EDGE.replace("-e CARGO_HOME=/cargo-home ", "-e RUSTFLAGS -e CARGO_HOME=/cargo-home ", 1)
        self.assertIn("must not inherit host RUSTFLAGS", "\n".join(
            pipeline.validate_smoke_isolation(CI_YML, inherited_flags)))
        no_env = SMOKE_EDGE.replace("-e CARGO_HOME=/cargo-home ", "", 1)
        self.assertIn("isolated CARGO_HOME at /cargo-home", "\n".join(pipeline.validate_smoke_isolation(CI_YML, no_env)))
        missing_ci_env = CI_YML.replace("          GAMJA_SMOKE_CARGO_HOME: ${{ runner.temp }}/smoke-cargo-home\n", "", 1)
        self.assertIn("must set `GAMJA_SMOKE_CARGO_HOME`", "\n".join(pipeline.validate_smoke_isolation(missing_ci_env, SMOKE_EDGE)))
        host_ci_env = CI_YML.replace("${{ runner.temp }}/smoke-cargo-home", "$HOME/.cargo/registry", 1)
        self.assertIn("must not point inside `$HOME/.cargo`", "\n".join(pipeline.validate_smoke_isolation(host_ci_env, SMOKE_EDGE)))
        chown_reg = CI_YML.replace(
            "      - name: Show sccache statistics",
            '      - name: Fix perms\n        run: sudo chown -R "$(id -u):$(id -g)" "$HOME/.cargo/registry"\n\n'
            "      - name: Show sccache statistics",
            1,
        )
        self.assertNotEqual(chown_reg, CI_YML)
        self.assertIn("must not `chown` `$HOME/.cargo/registry`", "\n".join(pipeline.validate_smoke_isolation(chown_reg, SMOKE_EDGE)))

    def test_metrics_partition_rejects_dead_override_and_durability_overlap(self) -> None:
        errors = pipeline.validate_metrics_partition(
            f'filter = "{pipeline.METRICS_TEST_FILTER}"', "package(bench) & binary(ci_metrics)"
        )
        self.assertEqual(len(errors), 2)


class ExecutionTests(unittest.TestCase):
    def test_parse_junit_by_package_sums_per_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "junit.xml"
            path.write_text(
                '<testsuites><testsuite name="s">'
                '<testcase classname="pool::integration" name="a" time="1.5"/>'
                '<testcase classname="pool" name="b" time="0.5"/>'
                '<testcase classname="model" name="c" time="bad"/>'
                "</testsuite></testsuites>",
                encoding="utf-8",
            )
            self.assertEqual(pipeline.parse_junit_by_package(path), {"pool": 2.0, "model": 0.0})

    def test_count_listed_tests_counts_only_filter_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "list.json"
            path.write_text(
                json.dumps(
                    {
                        "rust-suites": {
                            "pool": {
                                "testcases": {
                                    "a": {"filter-match": {"status": "matches"}},
                                    "b": {"filter-match": {"status": "mismatch"}},
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(pipeline.count_listed_tests(path), 1)

    def test_run_parallel_runs_all_tasks_and_reports_failures(self) -> None:
        results = pipeline.run_parallel([("ok", lambda: 0), ("bad", lambda: 3), ("boom", lambda: 1 // 0)])
        self.assertEqual(results, {"ok": 0, "bad": 3, "boom": 1})

    def test_parallel_cli_fails_when_any_command_fails(self) -> None:
        self.assertEqual(pipeline.main(["parallel", "--cmd", "a=true", "--cmd", "b=true"]), 0)
        self.assertEqual(pipeline.main(["parallel", "--cmd", "a=true", "--cmd", "b=exit 7"]), 1)

    def test_partition_errors_prove_exactly_once(self) -> None:
        full = {"b t1", "b t2", "b t3"}
        self.assertEqual(pipeline.partition_errors(full, [{"b t1", "b t3"}, {"b t2"}]), [])
        joined = "\n".join(pipeline.partition_errors(full, [{"b t1", "b t2"}, {"b t2", "b t9"}]))
        for needle in ("partitions 1 and 2", "in no partition", "not in the unpartitioned list"):
            self.assertIn(needle, joined)

    def test_parse_job_log_reads_summary_and_overhead(self) -> None:
        pre = "test (2)\tBuild and run\t"
        log = "\n".join(
            [
                "test (2)\tSet up job\t2026-12-10T08:00:00.0000000Z Current runner version",
                pre + "2026-12-10T08:02:00.1Z [deploy: ci unittests] ### test (lint): a b",
                pre + "2026-12-10T08:03:00.1Z ### test (2): a b:1/2",
                pre + "2026-12-10T08:03:00.2Z - Wall **150.0s** (planned 1s incl. setup) | work CPU",
                pre + "2026-12-10T08:03:00.3Z | phase | secs | CPU % | iowait % | exit |",
                pre + "2026-12-10T08:03:00.4Z | nextest fast | 35.1 | 25.2 | 36.8 | 0 |",
                f"test (2)\t{pipeline.DOWNLOAD_STEP}\t\ufeff2026-12-10T08:00:10.5Z Downloading single artifact",
                f"test (2)\t{pipeline.DOWNLOAD_STEP}\t2026-12-10T08:00:22.0Z Artifact download completed",
                "test (2)\tComplete job\t2026-12-10T08:03:10.0000000Z done",
            ]
        )
        jobs = pipeline.parse_job_log(log)
        self.assertEqual(jobs[2]["units"], ["a", "b:1/2"])
        self.assertEqual(jobs[2]["phases"], [{"phase": "nextest fast", "secs": 35.1}])
        self.assertEqual(jobs[2]["download_secs"], 11.5)
        self.assertEqual(jobs[2]["overhead_secs"], 190.0 - 11.5 - 150.0)

    def test_workflow_must_keep_the_measured_download_step(self) -> None:
        self.assertEqual(pipeline.validate_workflow_ssot(CI_YML), [])
        renamed = CI_YML.replace(f"- name: {pipeline.DOWNLOAD_STEP}", "- name: Fetch shard")
        self.assertIn("measure reads its span", "\n".join(pipeline.validate_workflow_ssot(renamed)))

    def _write_build_report(self, path: pathlib.Path) -> None:
        report = {
            "shard_archive_bytes": [16 * 2**20, 0],
            "shard_assignments": [["pool"], []],
            "shard_content_bytes": [{"pool": 16 * 2**20}, {}],
        }
        count = len(report["shard_assignments"])
        self.assertEqual(count, pipeline.TEST_JOBS)
        self.assertEqual(len(report["shard_archive_bytes"]), count)
        self.assertEqual(len(report["shard_content_bytes"]), count)
        path.write_text(json.dumps(report), encoding="utf-8")

    def test_measure_takes_slowest_attempt_per_unit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bdir = root / "build-report-3"
            bdir.mkdir()
            self._write_build_report(bdir / "build-report.json")
            rdir = root / pipeline.report_artifact_name(3, 1)
            rdir.mkdir()
            (rdir / "junit-fast-packages.xml").write_text(
                '<testsuites><testsuite name="s">'
                '<testcase classname="pool::integration" name="a" time="6"/>'
                '<testcase classname="pool" name="b" time="2"/>'
                "</testsuite></testsuites>",
                encoding="utf-8",
            )
            report = {
                "job": 1, "units": ["pool"], "packages": ["pool"], "runner_cpus": 4,
                "phases": [{"phase": "archive extract", "secs": 7.0},
                           {"phase": "nextest fast packages", "secs": 10.0}],
            }
            (rdir / "job-report.json").write_text(json.dumps(report), encoding="utf-8")
            log = "\n".join(
                [f"test (1)\t{pipeline.DOWNLOAD_STEP}\t2026-12-10T07:59:5{i}Z fetch" for i in (0, 9)]
                + ["test (1)\tRun\t2026-12-10T08:00:0%dZ %s" % (i, line)
                   for i, line in enumerate(
                       ["### test (1): pool", "- Wall **2.0s**", "| nextest fast | 20.0 | 1 | 1 | 0 |",
                        "| archive extract | 9.0 | 1 | 1 | 0 |"]
                   )]
            )
            out = pipeline.measure_timings(
                _timings({"pool": (0.0, 0.0)}), [rdir / "job-report.json"], [log], [bdir / "build-report.json"]
            )
            pool = out["units"]["pool"]
            self.assertEqual((pool["fast"], pool["fast_max"]), (16.0, 12.0))
            self.assertNotIn("compile", pool)
            self.assertNotIn("archive_extract_secs", out)
            self.assertEqual(out["archive_mib"], {"pool": 16.0})
            # (9s download + 7s own extraction) over the 16 MiB shard.
            self.assertEqual(out["archive_secs_per_mib"], 1.0)
            # 13s log span - 9s download - 2s wall.
            self.assertEqual(out["job_setup_secs"], 2.0)
            self.assertEqual(out["runner_cpus"], 4)


    def test_measure_preserves_unobserved_archive_weights_for_scoped_build(self) -> None:
        ci_bins = pipeline.INCLUDE_KEY_PREFIX + pipeline.CI_BINS_DIR.removeprefix("target/")
        previous = {"pool": 32.0, "volume": 24.0, ci_bins: 50.0}
        timings = _timings({"pool": (1.0, 0.0), "volume": (2.0, 0.0)}, archive_mib=previous)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bdir = root / "build-report-1"
            bdir.mkdir()
            build = bdir / "build-report.json"
            self._write_build_report(build)
            rdir = root / pipeline.report_artifact_name(1, 1)
            rdir.mkdir()
            report = rdir / "job-report.json"
            report.write_text(json.dumps({"job": 1, "units": ["pool"], "phases": []}), encoding="utf-8")

            out = pipeline.measure_timings(timings, [report], [], [build])

        self.assertEqual(out["archive_mib"], {"pool": 16.0, "volume": 24.0, ci_bins: 50.0})
        self.assertEqual(timings["archive_mib"], {"pool": 32.0, "volume": 24.0, ci_bins: 50.0})

    def _run_job_with_fake_phases(self, fail_phase: str | None = None, *, hotpath: bool = True, fixed_only: bool = False) -> tuple[int, list[tuple[str, list[str], dict]], list[tuple[str, str]], dict]:
        """Run cmd_run_job for a job holding a package, a shard, deploy and metrics with every
        phase faked; record each phase's command and env and every pair of overlapping phases."""
        lock = threading.Lock()
        active: set[str] = set()
        calls: list[tuple[str, list[str], dict]] = []
        overlaps: list[tuple[str, str]] = []

        def fake_phase(_self, name, cmd, env=None, cwd=None, stdout_path=None, *, forbid_compile=False):  # noqa: ANN001
            with lock:
                overlaps.extend((name, other) for other in active)
                active.add(name)
                calls.append((name, list(cmd), dict(env or {})))
            time.sleep(0.01)
            with lock:
                active.discard(name)
            return 3 if name == fail_phase else 0

        scope = {
            **pipeline.affected.ci_scope([], pipeline.workspace_metadata(), full=True),
            "build_packages": [] if fixed_only else ["pool", "big"] + (["bench"] if hotpath else []),
            "deploy_binaries": [] if fixed_only else ["gamja-gw-sqs"],
            "metrics_binaries": [] if fixed_only else ["gamja-gw-sqs"],
            "metrics_hotpath": hotpath,
        }
        units = [pipeline.DEPLOY_UNIT, pipeline.METRICS_UNIT]
        if not fixed_only:
            units = ["pool", "big:1/2", *units]
        plan = {"job": 1, "scope": scope, "assignments": [units, ["big:2/2"] if not fixed_only else []], "loads_secs": [1.0] * 2}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(pipeline, "plan_test_jobs", side_effect=AssertionError("test jobs run the shipped plan")), \
                mock.patch.object(pipeline, "runner_cpus", return_value=4), \
                mock.patch.object(pipeline, "partition_errors", return_value=[]), \
                mock.patch.object(pipeline, "listed_test_ids", return_value={"selected"}), \
                mock.patch.object(pipeline.JobRunner, "phase", fake_phase), \
                mock.patch.dict(pipeline.os.environ, {"GITHUB_STEP_SUMMARY": "", "RUSTC_WRAPPER": "sccache"}):
            report_out = pathlib.Path(tmp) / "report.json"
            plan_file = pathlib.Path(tmp) / pipeline.PLAN_FILE
            plan_file.parent.mkdir(parents=True)
            plan_file.write_text(json.dumps(plan), encoding="utf-8")
            args = argparse.Namespace(
                job=1, workspace=tmp, temp_dir=str(pathlib.Path(tmp) / "t"),
                config_file="unused", report_out=str(report_out), metrics_baseline="/baseline.json",
            )
            rc = pipeline.cmd_run_job(args)
            report = json.loads(report_out.read_text(encoding="utf-8"))
        return rc, calls, overlaps, report

    def test_run_job_runs_only_from_the_archive_under_the_rustc_guard(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases()
        self.assertEqual(rc, 0)
        self.assertEqual(report["failed"], [])
        names = [c[0] for c in calls]
        self.assertEqual(names[0], "archive extract")
        for phase in ("nextest fast packages", "nextest durability big:1/2", "deploy: deploy render", "metrics: ci_metrics tests"):
            self.assertIn(phase, names)
        for name, cmd, env in calls:
            if name.startswith(("deploy:", "metrics:")):
                self.assertNotIn("GAMJA_TEST_FAST_SYNC", env)
            joined = " ".join(cmd)
            for token in pipeline.COMPILE_TOKENS:
                self.assertNotIn(token, joined, name)
            self.assertNotEqual(cmd[0], "cargo", name)
            self.assertTrue(env["RUSTC"].endswith("rustc-guard/rustc"), name)
            self.assertNotIn("RUSTC_WRAPPER", env, name)
            if cmd[0] == "cargo-nextest":
                self.assertIn("--binaries-metadata", cmd, name)
                self.assertNotIn("-p", cmd, name)
        self.assertEqual(names[-1], "metrics: collect")

    def test_run_job_without_hotpath_passes_binary_lists_and_baseline(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases(hotpath=False)
        self.assertEqual(rc, 0, report)
        phases = {name: cmd for name, cmd, _ in calls}
        self.assertNotIn("metrics: hotpath", phases)
        self.assertNotIn("metrics: ci_metrics tests", phases)
        deploy_cmd = phases["deploy: deploy render"]
        self.assertEqual(deploy_cmd[deploy_cmd.index("--binaries") + 1], "gamja-gw-sqs")
        collect = phases["metrics: collect"]
        self.assertNotIn("--hotpath", collect)
        self.assertEqual(collect[collect.index("--binaries") + 1], "gamja-gw-sqs")
        self.assertEqual(collect[collect.index("--baseline") + 1], "/baseline.json")

    def test_fixed_only_run_never_extracts_or_runs_rust(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases(hotpath=False, fixed_only=True)
        self.assertEqual(rc, 0, report)
        self.assertFalse(any(cmd[0] in ("tar", "cargo-nextest", "cargo") for _, cmd, _ in calls))
        collect = next(cmd for name, cmd, _ in calls if name == "metrics: collect")
        self.assertEqual(collect[collect.index("--binaries") + 1], "")

    def test_archive_extract_failure_fails_the_job_without_running_tests(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases(fail_phase="archive extract")
        self.assertEqual(rc, 1)
        self.assertIn("archive extract", report["failed"])
        self.assertEqual([c[0] for c in calls], ["archive extract"])

    def _build_archive(self, archived: list[set[str]] | None = None, *, scope=None, missing=()) -> tuple[int, list[tuple[str, list[str]]], dict, pathlib.Path, list[str]]:
        """Run cmd_build_archive with every cargo phase faked against the real plan; return the
        exit code, phase calls, report, and the staged overlay files (relative)."""
        calls: list[tuple[str, list[str]]] = []
        lock = threading.Lock()
        timings = pipeline.load_timings()
        if scope is None:
            scope = pipeline.affected.ci_scope([], pipeline.workspace_metadata(), full=True)
        plan = pipeline.plan_test_jobs(pipeline.scoped_timings(timings, scope))
        built = _built_for(plan, hotpath=scope["metrics_hotpath"])
        for pkg in set(scope["build_packages"]) - set(scope["test_packages"]):
            built[pkg] = pkg
        shards = archived if archived is not None else _archive_like_nextest(plan, built, hotpath=scope["metrics_hotpath"])
        graph_binaries = sorted(set(pipeline.staged_binaries(scope)) | {
            b for pkg in scope["test_packages"] for b in pipeline.affected.SPAWN_BINARIES.get(pkg, ())
        })

        def fake_phase(_self, name, cmd, env=None, cwd=None, stdout_path=None, *, forbid_compile=False):  # noqa: ANN001
            with lock:
                calls.append((name, list(cmd)))
            if "--archive-file" in cmd:
                pathlib.Path(cmd[cmd.index("--archive-file") + 1]).write_bytes(b"z" * 1000)
            if stdout_path:
                deps = root / pipeline.CI_TARGET_DIR / "deps"
                deps.mkdir(parents=True, exist_ok=True)
                rust = {}
                for binary_id, name in built.items():
                    (deps / binary_id.replace("::", "-")).write_bytes(b"t" * 10)
                    rust[binary_id] = {"binary-name": name, "package-id": binary_id.split("::")[0] + "-id",
                                       "binary-path": str(deps / binary_id.replace("::", "-"))}
                meta = {"non-test-binaries": {"staged": [
                    {"path": f"{pipeline.CI_CARGO_PROFILE}/{b}"} for b in graph_binaries
                ]}}
                pathlib.Path(stdout_path).write_text(json.dumps({"rust-binaries": rust, "rust-build-meta": meta}), encoding="utf-8")
            if "--archive-file" in cmd:
                self.assertTrue(forbid_compile)
            return 0

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name).resolve()
        ci_dir = root / pipeline.CI_TARGET_DIR
        ci_dir.mkdir(parents=True)
        for b in graph_binaries:
            if b not in missing:
                (ci_dir / b).write_bytes(b"bin")
                (ci_dir / b).chmod(0o755)
        for rel in pipeline.UI_DIST_DIRS:
            (root / rel).mkdir(parents=True)
            (root / rel / "index.html").write_text("ui", encoding="utf-8")
        report_out = root / "build-report.json"
        args = argparse.Namespace(workspace=str(root), config_file=".config/nextest.toml",
                                  report_out=str(report_out), timings=str(pipeline.TIMINGS_PATH), scope=json.dumps(scope))
        archives = [str(root / pipeline.shard_stage_dir(j) / pipeline.ARCHIVE_FILE) for j in range(1, pipeline.TEST_JOBS + 1)]
        with mock.patch.object(pipeline.JobRunner, "phase", fake_phase), \
                mock.patch.object(pipeline, "built_binaries", return_value=built), \
                mock.patch.object(pipeline, "archived_binaries", side_effect=lambda a: shards[archives.index(str(a))]), \
                mock.patch.dict(pipeline.os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            rc = pipeline.cmd_build_archive(args)
        report = json.loads(report_out.read_text(encoding="utf-8"))
        staged = sorted(str(p.relative_to(root)) for p in (root / pipeline.SHARD_STAGE_DIR).rglob("*") if p.is_file())
        return rc, calls, report, root, staged

    def test_full_workspace_partitions_and_archives_an_unmeasured_member(self) -> None:
        name = "orchard-observer"
        meta = _workspace_with_member(name)
        self.assertNotIn(name, pipeline.load_timings()["units"])
        with mock.patch.object(pipeline, "workspace_metadata", return_value=meta):
            packages = pipeline.workspace_packages()
            self.assertIn(name, packages)
            timings = _workspace_timings()
            rc, calls, report, _, _ = self._build_archive()

        plan = pipeline.plan_test_jobs(timings)
        self.assertEqual(pipeline.verify_partitions(plan, packages, timings), [])

        self.assertEqual(rc, 0, report["failed"])
        self.assertEqual(report["shard_assignments"], plan["assignments"])
        filters = [
            cmd[cmd.index("-E") + 1] for _, cmd in calls if "--archive-file" in cmd
        ]
        self.assertEqual(sum(f"package(={name})" in expr for expr in filters), 1)
        self.assertNotIn(name, pipeline.load_timings()["units"])

    def test_build_archive_cuts_one_archive_per_job_from_the_shared_plan(self) -> None:
        rc, calls, report, root, staged = self._build_archive()
        self.assertEqual(rc, 0, report["failed"])
        plan = pipeline.plan_test_jobs(_workspace_timings())
        names = [c[0] for c in calls]
        self.assertEqual(names[:1], ["build tests"])
        self.assertEqual(sorted(names[1:]), [f"archive test ({j})" for j in range(1, pipeline.TEST_JOBS + 1)])
        self.assertEqual(names.count("build tests"), 1)
        for name, cmd in calls:
            self.assertEqual(cmd[cmd.index("--cargo-profile") + 1], pipeline.CI_CARGO_PROFILE)
            self.assertNotEqual(cmd[:2], ["cargo", "build"])
        for name, cmd in calls[1:]:
            job = int(name.split("(")[1].rstrip(")"))
            spec = pipeline.shard_archive_spec(plan["assignments"][job - 1])
            self.assertEqual(cmd[cmd.index("-E") + 1], spec["filterset"])
            for flag in pipeline.ARCHIVE_ZSTD_ARGS:
                self.assertIn(flag, cmd)
            tool = cmd[cmd.index("--tool-config-file") + 1]
            self.assertTrue(tool.startswith(f"{pipeline.ARCHIVE_TOOL}:"))
            self.assertEqual(pathlib.Path(tool.split(":", 1)[1]).read_text(encoding="utf-8"),
                             pipeline.archive_tool_config(spec["includes"]))
            self.assertEqual(cmd[cmd.index("--archive-file") + 1],
                             str(root / pipeline.shard_stage_dir(job) / pipeline.ARCHIVE_FILE))
        for job in range(1, pipeline.TEST_JOBS + 1):
            overlay = root / pipeline.shard_stage_dir(job)
            shipped = json.loads((overlay / pipeline.PLAN_FILE).read_text(encoding="utf-8"))
            self.assertEqual(shipped, {"job": job, "scope": pipeline.affected.ci_scope([], pipeline.workspace_metadata(), full=True), **plan})
            self.assertEqual(pipeline.load_shard_plan(overlay / pipeline.PLAN_FILE, job)["assignments"], plan["assignments"])
            wants_ui = "dashboard" in plan["assignments"][job - 1]
            for rel in pipeline.UI_DIST_DIRS:
                self.assertEqual((overlay / rel / "index.html").is_file(), wants_ui, (job, rel))
        self.assertFalse(any(p.startswith(f"{pipeline.SHARD_STAGE_DIR}/test-{pipeline.TEST_JOBS + 1}") for p in staged))
        self.assertEqual(report["archive_partition_errors"], [])
        self.assertEqual(report["shard_archive_bytes"], [1000] * pipeline.TEST_JOBS)
        self.assertEqual(report["shard_assignments"], plan["assignments"])
        for units, content in zip(plan["assignments"], report["shard_content_bytes"]):
            self.assertEqual(sorted(content), sorted(pipeline.archive_content_keys(units)))
            self.assertLessEqual(abs(sum(content.values()) - 1000), len(content))

    def test_build_archive_fails_when_a_binary_misses_its_shard(self) -> None:
        plan = pipeline.plan_test_jobs(_workspace_timings())
        shards = _archive_like_nextest(plan, _built_for(plan))
        shards[1] = shards[1] | shards[0]
        rc, _, report, _, _ = self._build_archive(archived=shards)
        self.assertEqual(rc, 1)
        self.assertIn("archive partition proof", report["failed"])
        self.assertTrue(report["archive_partition_errors"])

    def test_build_archive_only_plans_in_scope_units(self) -> None:
        scope = pipeline.affected.ci_scope(["crates/model/src/lib.rs"], pipeline.workspace_metadata())
        scope.update(packages=["model"], test_packages=["model"], build_packages=["model"], fixed_units=[], deploy_binaries=[], metrics_binaries=[], metrics_hotpath=False)
        rc, calls, report, _, _ = self._build_archive(scope=scope)
        self.assertEqual(rc, 0, report)
        self.assertEqual(sorted(u for a in report["shard_assignments"] for u in a), ["model"])
        self.assertEqual(len(calls), 2)  # one compile and one active shard
        for _, cmd in calls:
            self.assertNotIn("--workspace", cmd)
            self.assertEqual(cmd[cmd.index("-p") + 1], "model")
        scope.update(packages=[], test_packages=[], build_packages=[])
        rc, calls, report, _, _ = self._build_archive(scope=scope)
        self.assertEqual(rc, 0, report)
        self.assertEqual(calls, [])
        self.assertEqual(report["shard_assignments"], [[]] * pipeline.TEST_JOBS)

    def test_msa_scope_compiles_spawn_inputs_without_running_their_tests(self) -> None:
        scope = pipeline.affected.ci_scope(["apps/agent/src/main.rs"], pipeline.workspace_metadata())
        self.assertFalse(scope["full"])
        self.assertGreater(len(scope["build_packages"]), len(scope["packages"]))
        rc, calls, report, _, _ = self._build_archive(scope=scope)
        self.assertEqual(rc, 0, report)
        self.assertEqual(
            {pipeline.unit_archive_key(unit) for a in report["shard_assignments"] for unit in a},
            set(scope["test_packages"]) | set(scope["fixed_units"]),
        )
        for _, cmd in calls:
            actual = sorted(cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-p")
            self.assertEqual(actual, scope["build_packages"])

    def test_leaf_build_stages_only_selected_binary_and_no_hotpath_tests(self) -> None:
        scope = pipeline.affected.ci_scope(["apps/gw-sqs/src/main.rs"], pipeline.workspace_metadata())
        rc, calls, report, root, _ = self._build_archive(scope=scope)
        self.assertEqual(rc, 0, report)
        expected_build = ["gamja-gw-sqs", pipeline.affected.WORKSPACE_HACK_PACKAGE]
        self.assertEqual(report["build_packages"], expected_build)
        self.assertEqual(sorted(p.name for p in (root / pipeline.CI_BINS_DIR).iterdir()), ["gamja-gw-sqs"])
        self.assertEqual(sorted(p.name for p in (root / pipeline.CI_TARGET_DIR).iterdir()), ["deps", "gamja-gw-sqs"])
        for _, cmd in calls:
            self.assertEqual([cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-p"], expected_build)
            if "-E" in cmd:
                self.assertNotIn(f"(({pipeline.METRICS_TEST_FILTER}))", cmd[cmd.index("-E") + 1])

    def test_fixed_only_build_ships_a_plan_without_cargo_or_archive(self) -> None:
        scope = pipeline.affected.ci_scope(["scripts/ci/metrics.py"], pipeline.workspace_metadata())
        rc, calls, report, root, files = self._build_archive(scope=scope)
        self.assertEqual(rc, 0, report)
        self.assertEqual(calls, [])
        self.assertEqual(report["build_packages"], [])
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].endswith(pipeline.PLAN_FILE))
        self.assertEqual(json.loads((root / files[0]).read_text())["scope"], scope)

    def test_build_archive_reports_all_missing_staged_binaries(self) -> None:
        missing = ["gamja-gw-s3", "gamja-csi"]
        rc, calls, report, _, _ = self._build_archive(missing=missing)
        self.assertEqual(rc, 1)
        self.assertEqual([n for n, _ in calls], ["build tests"])
        for binary in missing:
            self.assertIn(binary, report["failed"][0])

    def test_staging_rejects_stale_executables_not_from_the_ci_graph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = pathlib.Path(tmp)
            ci_dir = workspace / pipeline.CI_TARGET_DIR
            ci_dir.mkdir(parents=True)
            for binary in pipeline.STAGED_BINARIES:
                path = ci_dir / binary
                path.write_bytes(b"stale")
                path.chmod(0o755)
            meta = workspace / "binaries.json"
            meta.write_text(json.dumps({"rust-build-meta": {"non-test-binaries": {}}}))
            self.assertEqual(pipeline.stage_binaries(workspace, meta, pipeline.STAGED_BINARIES, ()), sorted(pipeline.STAGED_BINARIES))

    def test_build_only_packages_do_not_run_tests_or_leak_into_shards(self) -> None:
        plan = {"assignments": [["model"], []]}
        built = {"model": "model", "gamja-gw-s3::staged_binary": "staged_binary"}
        extras = {"gamja-gw-s3"}
        self.assertEqual(pipeline.archive_partition_errors(
            plan, built, [{"model"}, set()], build_only=extras), [])
        self.assertTrue(pipeline.archive_partition_errors(
            plan, built, [{"model", "gamja-gw-s3::staged_binary"}, set()],
            build_only=extras))

    def test_archive_phase_rejects_compilation_even_when_cargo_succeeds(self) -> None:
        for line in ("   Compiling model v0.1.0", "\x1b[1m   Compiling\x1b[0m model v0.1.0"):
            rc = pipeline.JobRunner().phase("archive", [sys.executable, "-c", f"print({line!r})"], forbid_compile=True)
            self.assertEqual(rc, 1)
        rc = pipeline.JobRunner().phase("archive", [sys.executable, "-c", "print('Finished ci profile')"], forbid_compile=True)
        self.assertEqual(rc, 0)

    def test_deploy_and_metrics_require_fast_sync_unset(self) -> None:
        with mock.patch.dict(pipeline.os.environ, {"GAMJA_TEST_FAST_SYNC": "0"}):
            with self.assertRaisesRegex(SystemExit, "GAMJA_TEST_FAST_SYNC unset"):
                self._run_job_with_fake_phases()

    def test_rustc_guard_fails_any_compile_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = pipeline.rustc_guard_env({"RUSTC_WRAPPER": "sccache", "PATH": "/usr/bin:/bin"}, pathlib.Path(tmp))
            self.assertNotIn("RUSTC_WRAPPER", env)
            self.assertEqual(env["RUSTC"], env["CARGO_BUILD_RUSTC"])
            proc = subprocess.run([env["RUSTC"], "-vV"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(proc.returncode, 1)
            self.assertIn(pipeline.RUSTC_GUARD_MESSAGE, proc.stderr)


if __name__ == "__main__":
    unittest.main()
