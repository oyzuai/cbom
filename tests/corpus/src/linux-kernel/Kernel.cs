using System.Runtime.InteropServices;

public static class Kernel
{
    [DllImport("libc")]
    private static extern int socket(int family, int kind, int protocol);

#if NET
    public static int Open() => socket(38, 5, 0);
#endif
}
