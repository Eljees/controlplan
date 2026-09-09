# S1 sandbox

S1 isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout.

`agent-sandbox` is a separate executable. `agentd` does not import it. Default: isolated git worktree, host home hidden, network deny.

S2 / S3 (Landlock, seccomp, gVisor) are not in this release. Cursor Write against the primary checkout stays outside the S1 boundary until the editor uses that worktree.
