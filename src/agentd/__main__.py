from __future__ import annotations

import argparse
import os
import sys

from agentd.server import DEFAULT_BIND, DEFAULT_PORT, serve
from control_kernel.workspace import Workspace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentd")
    sub = parser.add_subparsers(dest="command", required=True)
    serve_p = sub.add_parser("serve")
    serve_p.add_argument("--root", default=os.environ.get("AGENTCONTROL_ROOT", ".agentcontrol"))
    serve_p.add_argument("--host", default=DEFAULT_BIND)
    serve_p.add_argument("--port", type=int, default=DEFAULT_PORT)
    serve_p.add_argument(
        "--require-credential",
        action="store_true",
        help="Deny intercept unless a workspace-signed capability credential is presented (Level 2).",
    )
    serve_p.add_argument(
        "--audience",
        default=os.environ.get("AGENTD_AUDIENCE", "agentd://local"),
        help="Audience the credential must name (default agentd://local).",
    )
    args = parser.parse_args(argv)
    if args.command == "serve":
        require = args.require_credential or os.environ.get("AGENTD_REQUIRE_CREDENTIAL", "").lower() in {
            "1",
            "true",
            "yes",
        }
        workspace = Workspace(args.root)
        server = serve(
            workspace,
            host=args.host,
            port=args.port,
            require_credential=require,
            audience=args.audience,
        )
        bind_host, bind_port = server.server_address[:2]
        host = (
            bind_host.decode()
            if isinstance(bind_host, (bytes, bytearray))
            else str(bind_host)
        )
        print(f"agentd listening on http://{host}:{bind_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
