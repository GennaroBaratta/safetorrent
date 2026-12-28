// Generic Verify V2, no UI. Use the certificate from this verification's provider state.
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

public static class NativeTrust {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FileInfo {
        public uint size;
        public string path;
        public IntPtr handle, subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Data {
        public uint size;
        public IntPtr policy, sip;
        public uint ui, revocation, choice;
        public IntPtr file;
        public uint action;
        public IntPtr state, url;
        public uint flags, context;
        public IntPtr settings;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProviderCert {
        public uint size;
        public IntPtr cert;
    }
    [DllImport("wintrust.dll", ExactSpelling=true)]
    static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref Data data);
    [DllImport("wintrust.dll", ExactSpelling=true)]
    static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll", ExactSpelling=true)]
    static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr data, uint n, bool counter, uint index);
    [DllImport("wintrust.dll", ExactSpelling=true)]
    static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);

    public static int Check(string path, out string thumbprint) {
        thumbprint = "";
        Guid action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        FileInfo info = new FileInfo { size = (uint)Marshal.SizeOf(typeof(FileInfo)), path = path };
        Data data = new Data { size=(uint)Marshal.SizeOf(typeof(Data)), ui=2,
            revocation=1, choice=1, action=1, flags=0x80 | 0x2000 };
        data.file = Marshal.AllocHGlobal((int)info.size);
        Marshal.StructureToPtr(info, data.file, false);
        try {
            int result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            if (result != 0 || data.state == IntPtr.Zero) return result;
            IntPtr provider = WTHelperProvDataFromStateData(data.state);
            if (provider == IntPtr.Zero) return result;
            IntPtr signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if (signer == IntPtr.Zero) return result;
            IntPtr link = WTHelperGetProvCertFromChain(signer, 0);
            if (link == IntPtr.Zero) return result;
            var cert = (ProviderCert)Marshal.PtrToStructure(link, typeof(ProviderCert));
            if (cert.cert != IntPtr.Zero)
                using (var leaf = new X509Certificate2(cert.cert)) thumbprint = leaf.Thumbprint;
            return result;
        } finally {
            data.action = 2;
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            Marshal.DestroyStructure(data.file, typeof(FileInfo));
            Marshal.FreeHGlobal(data.file);
        }
    }
}
