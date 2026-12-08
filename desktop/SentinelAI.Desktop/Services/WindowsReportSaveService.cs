using System.IO;
using System.Windows;
using Microsoft.Win32;
using SentinelAI.Desktop.Foundation;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Services;

public sealed class WindowsReportSaveService : IReportSaveService, IDiagnosticsSaveService
{
    private readonly Func<Window?> _owner;
    private readonly Func<SaveFileDialog, Window, bool?> _showDialog;

    public WindowsReportSaveService(Func<Window?> owner) : this(owner, (dialog, window) => dialog.ShowDialog(window)) { }

    internal WindowsReportSaveService(Func<Window?> owner, Func<SaveFileDialog, Window, bool?> showDialog)
    {
        _owner = owner;
        _showDialog = showDialog;
    }

    public Task<ReportSaveResult> SaveAsync(SecurityReportDocument document, CancellationToken cancellationToken)
    {
        var (title, filter) = document.Kind == ReportKind.Security
            ? (T("Save security report"), T("HTML security report (*.html)|*.html"))
            : (T("Save pilot outcomes report"), T("HTML pilot outcomes report (*.html)|*.html"));
        return SaveAsync(document.SuggestedFileName, ".html", title, filter,
            (path, overwrite) => ReportFileWriter.SaveAsync(path, document, overwrite, cancellationToken), cancellationToken);
    }

    public Task<ReportSaveResult> SaveAsync(DiagnosticsDocument document, CancellationToken cancellationToken) =>
        SaveAsync(document.SuggestedFileName, ".zip", T("Save support package"), T("ZIP support package (*.zip)|*.zip"),
            (path, overwrite) => ReportFileWriter.SaveAsync(path, document, overwrite, cancellationToken), cancellationToken);

    private async Task<ReportSaveResult> SaveAsync(string suggestedFileName, string extension, string title, string filter,
        Func<string, bool, Task<ReportSaveResult>> save, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var window = _owner();
        if (window is null || !window.Dispatcher.CheckAccess()) return new(ReportSaveOutcome.Failed);
        var dialog = new SaveFileDialog
        {
            Title = title,
            FileName = suggestedFileName,
            DefaultExt = extension,
            Filter = filter,
            AddExtension = true,
            OverwritePrompt = true,
            CheckPathExists = true,
            ValidateNames = true
        };
        var replaceConfirmedDestination = false;
        dialog.FileOk += (_, _) => replaceConfirmedDestination = File.Exists(dialog.FileName);
        if (_showDialog(dialog, window) != true) return new(ReportSaveOutcome.Cancelled);
        cancellationToken.ThrowIfCancellationRequested();
        // The dialog confirms replacing an existing file. A new destination that
        // appears during the write is preserved by the no-overwrite move.
        return await save(dialog.FileName, replaceConfirmedDestination);
    }
}
