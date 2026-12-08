using System.IO;
using System.Windows;
using Microsoft.Win32;
using SentinelAI.Desktop.Foundation;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Services;

internal static class WindowsEnrollmentCodeActions
{
    internal static void Copy(ComputerEnrollmentViewModel enrollment)
    {
        if (enrollment.IssuedCodesText is not { Length: > 0 } codes) return;
        // Keep enrollment secrets out of Windows clipboard history and cloud sync.
        var data = new DataObject(DataFormats.UnicodeText, codes);
        foreach (var format in new[] { "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard" })
            data.SetData(format, new MemoryStream(BitConverter.GetBytes(0)));
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(BitConverter.GetBytes(0)));
        Clipboard.SetDataObject(data, copy: true);
    }

    internal static void Save(Window? owner, ComputerEnrollmentViewModel enrollment)
    {
        if (enrollment.IssuedCodes.Count == 0) return;
        var dialog = new OpenFolderDialog { Title = T("Choose a folder for the enrollment code files") };
        if (dialog.ShowDialog(owner) != true || enrollment.IssuedCodes.Count == 0) return;
        try { EnrollmentCodeFiles.Write(dialog.FolderName, enrollment.IssuedCodes); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(owner, T("The code files could not be saved there. Choose another folder."), "SentinelAI",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
