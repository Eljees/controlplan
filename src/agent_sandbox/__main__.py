"""agent-sandbox — execution containment. agentd does not import this module."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from agent_sandbox.backend import SandboxUnavailable
from agent_sandbox.coverage import render_coverage
from agent_sandbox.persist import list_instances, load_instance
from agent_sandbox.service import destroy_sandbox, plan_sandbox, run_sandbox
from agent_sandbox.worktree import WorktreeError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-sandbox",
        description="OS execution containment beside agentd. Does not authorize.",
    )
    parser.add_argument("--root", type=Path, default=Path(os.environ.get("AGENTCONTROL_ROOT", ".agentcontrol")))
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    sub = parser.add_subparsers(dest="command", required=True)
    _add_plan_start(sub)
    run_p = sub.add_parser("run")
    _add_common(run_p)
    run_p.add_argument("--id")
    run_p.add_argument("argv", nargs=argparse.REMAINDER)
    sub.add_parser("list")
    status_p = sub.add_parser("status")
    status_p.add_argument("--id", required=True)
    dest_p = sub.add_parser("destroy")
    dest_p.add_argument("--id")
    dest_p.add_argument("--task")
    sub.add_parser("coverage")
    args = parser.parse_args(argv)
    try:
        return _dispatch(args)
    except (SandboxUnavailable, WorktreeError, FileNotFoundError) as exc:
        print(str(exc))
        return 1


def _add_plan_start(sub: argparse._SubParsersAction) -> None:
    for name in ("plan", "start"):
        p = sub.add_parser(name)
        _add_common(p)
        p.add_argument("--format", choices=["text", "json"], default="text")


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--task", default="task:sandbox")
    parser.add_argument("--contract", type=Path)
    parser.add_argument("--level", choices=["S0", "S1", "S2", "S3"])
    parser.add_argument("--network", action="store_true", help="Unrestricted network. Labeled. Default deny.")
    parser.add_argument("--backend", choices=["linux", "lima", "none", "oci", "gvisor"])
    parser.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "coverage":
        print(render_coverage())
        return 0
    if args.command == "list":
        print(json.dumps(list_instances(args.root), indent=2))
        return 0
    if args.command == "status":
        instance = load_instance(args.root, args.id)
        print(
            json.dumps(
                {"id": instance.id, "backend": instance.backend, "workspace": instance.compiled.workspace},
                indent=2,
            )
        )
        return 0
    if args.command == "destroy":
        destroy_sandbox(repo=args.repo, root=args.root, sandbox_id=getattr(args, "id", None), task=getattr(args, "task", None))
        return 0
    if args.command in {"plan", "start"}:
        payload = plan_sandbox(
            repo=args.repo,
            root=args.root,
            task=args.task,
            contract=args.contract,
            level=args.level,
            network=args.network,
            env=args.env,
            backend_name=args.backend,
            persist=args.command == "start",
        )
        if args.format == "json":
            print(json.dumps({"id": payload["instance"].id, "plan": payload["plan"]}, indent=2, default=str))
        else:
            print(payload["text"])
        return 0
    command = [item for item in (getattr(args, "argv", None) or []) if item != "--"]
    if not command:
        print("sandbox run needs a command after --")
        return 2
    result = run_sandbox(
        repo=args.repo,
        root=args.root,
        command=command,
        sandbox_id=getattr(args, "id", None),
        task=args.task,
        contract=args.contract,
        level=args.level,
        network=args.network,
        env=args.env,
        backend_name=args.backend,
    )
    print(json.dumps(result, indent=2, default=str))
    return int(result.get("returncode") or 0)


if __name__ == "__main__":
    raise SystemExit(main())
