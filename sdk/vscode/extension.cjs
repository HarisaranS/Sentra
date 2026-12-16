const vscode = require("vscode");
const { scanWorkspace, diagnosticsForReport } = require("./scanner.cjs");

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection("Sentra");
  let latest = 0;
  const command = vscode.commands.registerCommand("sentra.scanWorkspace", async () => {
    if (!vscode.workspace.isTrusted) {
      vscode.window.showWarningMessage("Sentra requires a trusted workspace.");
      return;
    }
    const folders = vscode.workspace.workspaceFolders ?? [];
    const folder = folders.length === 1 ? folders[0] : await vscode.window.showWorkspaceFolderPick();
    if (!folder) {
      return;
    }
    const generation = ++latest;
    const settings = vscode.workspace.getConfiguration("sentra", folder.uri);
    await vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification, title: "Scanning with Sentra", cancellable: true,
    }, async (_, token) => {
      const controller = new AbortController();
      const cancellation = token.onCancellationRequested(() => controller.abort());
      try {
        const report = await scanWorkspace(
          folder.uri.fsPath, settings.get("executable", "sentra"),
          settings.get("advisoryDatabase", ""), controller.signal,
        );
        const findings = await diagnosticsForReport(folder.uri.fsPath, report);
        if (generation !== latest || token.isCancellationRequested) {
          return;
        }
        const diagnostics = new Map();
        for (const finding of findings) {
          const level = finding.severity === "critical" || finding.severity === "high"
            ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
          const range = new vscode.Range(finding.line, 0, finding.line, 0);
          const diagnostic = new vscode.Diagnostic(range, finding.message, level);
          diagnostic.source = "Sentra";
          diagnostic.code = finding.rule;
          const list = diagnostics.get(finding.filename) ?? [];
          list.push(diagnostic);
          diagnostics.set(finding.filename, list);
        }
        collection.clear();
        collection.set([...diagnostics].map(([file, items]) => [vscode.Uri.file(file), items]));
        vscode.window.setStatusBarMessage(`Sentra reported ${findings.length} diagnostics`, 5000);
      } catch (error) {
        if (!token.isCancellationRequested && generation === latest) {
          vscode.window.showErrorMessage(error.message);
        }
      } finally {
        cancellation.dispose();
      }
    });
  });
  context.subscriptions.push(collection, command);
}
module.exports = { activate };
