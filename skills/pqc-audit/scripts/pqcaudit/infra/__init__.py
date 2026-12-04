"""Read-only infrastructure collectors (opt-in).  `pqc.py infra --local --k8s --aws --gcp --azure`.

Each collector shells out to the CLI the user already has configured (openssl, ssh, kubectl, aws, gcloud, az),
issues list/describe/get calls only, and returns an inventory envelope with findings, errors, the exact
commands it ran and the TLS/SSH endpoints it discovered (input for `pqc.py probe --from-infra`).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, Type

from .base import Collector, Runner


def _registry() -> List[Tuple[str, Type[Collector]]]:
    from .aws import AwsCollector
    from .azure import AzureCollector
    from .gcp import GcpCollector
    from .k8s import K8sCollector
    from .local import LocalCollector
    return [("local", LocalCollector), ("k8s", K8sCollector), ("aws", AwsCollector), ("gcp", GcpCollector),
            ("azure", AzureCollector)]


def make_runner(args: Any) -> Runner:
    return Runner(timeout=getattr(args, "timeout", 60) or 60, record_dir=getattr(args, "record", None),
                  replay=getattr(args, "replay", None))


def run_collectors(args: Any, runner: Optional[Runner] = None) -> Dict[str, Dict[str, Any]]:
    runner = runner or make_runner(args)
    results: Dict[str, Dict[str, Any]] = {}
    for name, cls in _registry():
        if not getattr(args, name, False):
            continue
        c = cls(runner, args)
        try:
            c.collect()
        except Exception as ex:  # noqa: BLE001 - one broken collector must not lose the others' results
            c.errors.append({"command": f"{name} collector", "error": f"{type(ex).__name__}: {ex}"})
        results[name] = c.envelope()
    for p in runner.save():
        results.setdefault("_recorded", {}).setdefault("files", []).append(p)
    results.pop("_recorded", None)
    return results


__all__ = ["run_collectors", "make_runner", "Runner", "Collector"]
