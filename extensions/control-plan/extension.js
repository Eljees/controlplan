/* Control Plan panel. Shells out to agentctl watch / explain / hunk.
 * Observer only. No TypeScript sqlite joins and no kernel calls.
 */
const vscode = require("vscode");
const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

function workspaceFolder() {
  const folder = vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0];
  return folder ? folder.uri.fsPath : process.cwd();
}

function loadPointer() {
  const root = workspaceFolder();
  const pointer = path.join(root, ".vscode", "control-plan.json");
  try {
    return JSON.parse(fs.readFileSync(pointer, "utf8"));
  } catch (_err) {
    return {};
  }
}

function agentctl(args) {
  const cfg = vscode.workspace.getConfiguration("controlPlan");
  const pointer = loadPointer();
  const bin = cfg.get("bin") || pointer.cli || "agentctl";
  const records = cfg.get("root") || pointer.root || ".agentcontrol";
  const result = spawnSync(bin, ["--root", records, ...args], {
    cwd: workspaceFolder(),
    encoding: "utf8",
  });
  return {
    code: result.status == null ? 1 : result.status,
    stdout: result.stdout || "",
    stderr: result.stderr || "",
  };
}

function watchSnapshot() {
  const ran = agentctl(["watch", "--format", "json", "--limit", "30"]);
  if (!ran.stdout.trim()) {
    return { error: ran.stderr || "agentctl watch produced no output" };
  }
  try {
    return JSON.parse(ran.stdout);
  } catch (_err) {
    return { error: "agentctl watch did not return JSON" };
  }
}

class WatchProvider {
  constructor() {
    this._onDidChange = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChange.event;
  }

  refresh() {
    this._onDidChange.fire();
  }

  getTreeItem(element) {
    return element;
  }

  getChildren(element) {
    const snap = watchSnapshot();
    if (snap.error) {
      return [leaf(snap.error)];
    }
    if (!element) {
      return [
        leaf(`Task  ${snap.task || "-"}`),
        leaf(`Session  ${snap.session || "-"}`),
        leaf(`Last seq  ${snap.last_seq || 0}`),
        section("Requirements", snap.requirements || []),
        section("Pending", snap.pending || []),
        section("Live", (snap.live || []).slice(-8)),
      ];
    }
    return element.children || [];
  }
}

function section(label, rows) {
  const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.Expanded);
  item.children = rows.length
    ? rows.map((row) => leaf(formatRow(row)))
    : [leaf("(none)")];
  return item;
}

function formatRow(row) {
  if (typeof row === "string") {
    return row;
  }
  if (row.statement) {
    return `${row.mark || ""} ${row.statement}  ${row.state || ""}`.trim();
  }
  if (row.type) {
    return `${row.type}  ${row.target || ""}`.trim();
  }
  if (row.tool) {
    return `${row.tool}  ${row.mark || ""}`.trim();
  }
  return JSON.stringify(row);
}

function leaf(label) {
  const item = new vscode.TreeItem(String(label), vscode.TreeItemCollapsibleState.None);
  item.children = [];
  return item;
}

class HunkLens {
  provideCodeLenses(document) {
    const rel = vscode.workspace.asRelativePath(document.uri);
    const ran = agentctl(["hunk", "--file", rel, "--format", "json"]);
    if (!ran.stdout.trim()) {
      return [];
    }
    let note;
    try {
      note = JSON.parse(ran.stdout);
    } catch (_err) {
      return [];
    }
    const title = [
      note.relation,
      (note.requirements || []).join(", "),
      note.action ? `recommended: ${note.action}` : "",
      note.drift ? "TASK DRIFT" : "",
    ]
      .filter(Boolean)
      .join(" · ");
    const lens = new vscode.CodeLens(new vscode.Range(0, 0, 0, 0), {
      title: title || "Control Plan hunk",
      command: "controlPlan.explainFile",
      arguments: [rel],
    });
    return [lens];
  }
}

function activate(context) {
  const provider = new WatchProvider();
  context.subscriptions.push(
    vscode.window.registerTreeDataProvider("controlPlan.watch", provider),
    vscode.languages.registerCodeLensProvider({ scheme: "file" }, new HunkLens()),
    vscode.commands.registerCommand("controlPlan.refresh", () => provider.refresh()),
    vscode.commands.registerCommand("controlPlan.explainRequirement", async () => {
      const statement = await vscode.window.showInputBox({ prompt: "Requirement" });
      if (!statement) {
        return;
      }
      const ran = agentctl(["explain", "--requirement", statement]);
      showOutput(ran.stdout || ran.stderr);
    }),
    vscode.commands.registerCommand("controlPlan.explainFile", async (filePath) => {
      const rel =
        filePath ||
        (vscode.window.activeTextEditor &&
          vscode.workspace.asRelativePath(vscode.window.activeTextEditor.document.uri));
      if (!rel) {
        return;
      }
      const ran = agentctl(["explain", "--file", rel]);
      showOutput(ran.stdout || ran.stderr);
    }),
    vscode.commands.registerCommand("controlPlan.handoff", () => {
      const ran = agentctl(["handoff"]);
      showOutput(ran.stdout || ran.stderr);
    })
  );
}

function showOutput(text) {
  const channel = vscode.window.createOutputChannel("Control Plan");
  channel.clear();
  channel.append(text || "");
  channel.show(true);
}

function deactivate() {}

module.exports = { activate, deactivate };
