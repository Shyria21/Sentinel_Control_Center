using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Sentinel;

/// <summary>
/// Pilote PawnIO (d'un autre auteur), nécessaire aux températures du processeur et de la carte mère.
/// Installé par winget, l'outil de Windows, qui le télécharge depuis son site officiel et vérifie le fichier.
/// Toujours avec l'accord de l'utilisateur : case de l'installation ou bouton du bandeau.
/// </summary>
sealed class PawnIo
{
    const string PackageId = "namazso.PawnIO";
    const string WingetFamily = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe";
    static readonly TimeSpan Limit = TimeSpan.FromMinutes(10);

    /// <summary>State : missing, installing, error, reboot ou installed.</summary>
    public sealed record Info(string State, string Message = "");

    public Info Current { get; private set; } = new(IsInstalled() ? "installed" : "missing");

    public static bool IsInstalled()
    {
#if DEBUG
        if (Environment.GetEnvironmentVariable("DCC_TEST_PAWNIO") is { Length: > 0 } f) return File.Exists(f); // essais
#endif
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            try
            {
                using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var k = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO");
                if (k?.GetValue("DisplayVersion") != null) return true;
            }
            catch { }
        return false;
    }

    /// <summary>Installe le pilote sans fenêtre. Ne lance jamais d'erreur : le résultat est dans Current.</summary>
    /// <param name="changed">Appelé à chaque changement d'état.</param>
    public async Task InstallAsync(Action changed)
    {
        if (Current.State == "installing") return;
        void Set(Info i) { Current = i; changed(); }
        if (IsInstalled()) { Set(new("installed")); return; }
        Set(new("installing"));
        const string Manual = "PawnIO peut aussi être téléchargé sur pawnio.eu.";
        try
        {
            var winget = await Task.Run(WingetPath);
            if (winget == null) { Set(new("error", "L'outil winget de Windows est introuvable. " + Manual)); return; }
            var psi = new ProcessStartInfo(winget) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory };
            foreach (var a in new[] { "install", "--id", PackageId, "--exact", "--source", "winget", "--silent",
                         "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity" }) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi) ?? throw new InvalidOperationException();
            using var limit = new CancellationTokenSource(Limit);
            await p.WaitForExitAsync(limit.Token);
            const int RebootToFinish = unchecked((int)0x8A150109), RebootBefore = unchecked((int)0x8A15010A);
            Set(p.ExitCode is RebootToFinish or RebootBefore ? new("reboot", p.ExitCode == RebootBefore ? "Redémarrez le PC, puis réessayez." : "")
                : IsInstalled() ? new("installed")
                : new("error", $"Vérifiez la connexion Internet, puis réessayez. {Manual} (code {p.ExitCode:X8})"));
        }
        catch (OperationCanceledException) { Set(IsInstalled() ? new("installed") : new("error", "L'installation prend trop de temps. Réessayez plus tard. " + Manual)); }
        catch (Exception ex) { Set(new("error", $"{ex.Message} {Manual}")); }
    }

    /// <summary>
    /// winget dans le dossier protégé de Windows. Le raccourci « winget » habituel est dans le dossier de l'utilisateur,
    /// que n'importe quel programme peut modifier : il ne doit pas être lancé en administrateur.
    /// </summary>
    static string? WingetPath()
    {
#if DEBUG
        if (Environment.GetEnvironmentVariable("DCC_TEST_WINGET") is { Length: > 0 } t) return File.Exists(t) ? t : null; // essais
#endif
        uint count = 0, size = 0;
        const int InsufficientBuffer = 122;
        if (GetPackagesByPackageFamily(WingetFamily, ref count, null, ref size, IntPtr.Zero) != InsufficientBuffer || count == 0) return null;
        var names = new IntPtr[count];
        var pin = GCHandle.Alloc(new char[size], GCHandleType.Pinned); // les noms rendus pointent dans ce tampon
        try
        {
            if (GetPackagesByPackageFamily(WingetFamily, ref count, names, ref size, pin.AddrOfPinnedObject()) != 0) return null;
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + "\\";
            foreach (var n in names.Take((int)count))
            {
                uint len = 1024;
                var buf = new char[len];
                if (GetPackagePathByFullName(Marshal.PtrToStringUni(n)!, ref len, buf) != 0) continue;
                var exe = Path.GetFullPath(Path.Combine(new string(buf, 0, Array.IndexOf(buf, '\0')), "winget.exe"));
                if (exe.StartsWith(root, StringComparison.OrdinalIgnoreCase) && File.Exists(exe)) return exe;
            }
            return null;
        }
        finally { pin.Free(); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern int GetPackagesByPackageFamily(string family, ref uint count, [Out] IntPtr[]? names, ref uint size, IntPtr buffer);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern int GetPackagePathByFullName(string fullName, ref uint len, [Out] char[] path);
}
