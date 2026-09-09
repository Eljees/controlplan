# Control Plan panel

VS Code / Cursor sidebar that **shells out** to `controlplan watch`, `explain`, `hunk`, and `handoff`.

It does not join `records.sqlite` in TypeScript. It does not call `authorize()`. It does not sandbox Cursor Apply. Cursor Apply stays the diff viewer; hunk CodeLens is REQ / risk / recommended Accept or Reject.

```bash
controlplan install --ide
```

Then install this folder as a local extension (`Developer: Install Extension from Location…` → `extensions/control-plan`).
