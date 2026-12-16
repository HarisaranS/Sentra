# Sentra for VS Code

The extension uses an existing local Sentra executable. Open this directory in VS Code and launch an Extension Development Host from the Run and Debug panel, or run `code --extensionDevelopmentPath /absolute/path/to/sentra/sdk/vscode`. In a trusted workspace, run **Sentra: Scan Workspace** from the Command Palette.

Set `sentra.executable` to an absolute path if the executable is outside PATH. Set `sentra.advisoryDatabase` to a local snapshot for vulnerability diagnostics. The extension reports secrets, configuration findings, and vulnerability matches with local file locations. Archive paths and findings with active waivers are omitted from editor diagnostics.

Run `npm test` in this directory to validate the scanner adapter.
