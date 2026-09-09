"""gVisor backend — S3 untrusted/multi-tenant. Not implemented."""

from agent_sandbox.backend import UnimplementedSandbox


class GVisorSandbox(UnimplementedSandbox):
    def __init__(self) -> None:
        super().__init__("gvisor", "S3")
