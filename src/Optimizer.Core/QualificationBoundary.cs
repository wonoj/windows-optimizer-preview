using System.Runtime.InteropServices;

namespace Optimizer.Core;

internal static class QualificationBoundary
{
    internal const uint ServerDatacenter = 0x00000008;

    internal static bool AllowsMutation(Version version, uint product, Architecture os, Architecture process) =>
        version is { Major: 10, Minor: 0, Build: 26100 } && product == ServerDatacenter
        && os == Architecture.X64 && process == Architecture.X64;
}
