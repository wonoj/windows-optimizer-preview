using System.Runtime.InteropServices;
using Optimizer.Core;

namespace Optimizer.Windows;

internal static class CleanupEnvironment
{
    internal static bool AllowsMutation()
    {
        var version = Environment.OSVersion.Version;
        return OperatingSystem.IsWindows()
            && GetProductInfo((uint)version.Major, (uint)version.Minor, 0, 0, out var product)
            && QualificationBoundary.AllowsMutation(version, product,
                RuntimeInformation.OSArchitecture, RuntimeInformation.ProcessArchitecture);
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProductInfo(uint major, uint minor, uint servicePackMajor, uint servicePackMinor,
        out uint productType);
}
