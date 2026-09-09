"""OCI runtime backend — S2/S3. Not implemented."""

from agent_sandbox.backend import UnimplementedSandbox


class OCISandbox(UnimplementedSandbox):
    def __init__(self) -> None:
        super().__init__("oci", "S2")
