// Source-only observational admission preflight for one disposable service fixture.
// No Main, no automatic execution. Not a GPU/model/job inventory or dispatch gate.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

internal static class ServiceHostGuard {
    const ulong MiB=1048576, RamCap=13500, VramCap=4800, Margin=768;
    const string NvidiaSHA="13d2d03555f8a6b0e2832943b5a0788e4ca51fc04c97ab099e4a6e5b67086ad1";
    const string NvidiaArgs="--query-gpu=index,name,memory.used --format=csv,noheader,nounits";
    const int OutputLimit=4096, QueryDeadlineMs=2000, FreshDeadlineMs=5000;

    [StructLayout(LayoutKind.Sequential)] struct MemoryStatus {
        public uint Length,Load;
        public ulong TotalPhys,AvailPhys,TotalPageFile,AvailPageFile,TotalVirtual,AvailVirtual,AvailExtendedVirtual;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);

    public sealed class Observation {
        public readonly ulong RamUsedMiB,PhysicalAvailableMiB,CommitAvailableMiB,VramUsedMiB;
        public readonly long SampleElapsedMs;
        public readonly DateTime ObservedUtc;
        public readonly bool AuthorizesDispatch=false;
        internal Observation(ulong used,ulong available,ulong commit,ulong vram,long elapsed) {
            RamUsedMiB=used;PhysicalAvailableMiB=available;CommitAvailableMiB=commit;
            VramUsedMiB=vram;SampleElapsedMs=elapsed;ObservedUtc=DateTime.UtcNow;
        }
    }
    static void Check(bool value,string message) {
        if(!value)throw new InvalidOperationException(message);
    }
    static MemoryStatus ReadMemory() {
        MemoryStatus data=new MemoryStatus();
        data.Length=(uint)Marshal.SizeOf(typeof(MemoryStatus));
        Check(GlobalMemoryStatusEx(ref data) && data.TotalPhys>=8192*MiB
            && data.AvailPhys<=data.TotalPhys && data.TotalPageFile>0
            && data.AvailPageFile<=data.TotalPageFile && data.Load<=100,
            "required native memory evidence unavailable");
        return data;
    }
    static ulong CeilMiB(ulong bytes){return bytes/MiB+(bytes%MiB==0?0UL:1UL);}
    // Pure RAM-only projection of caller-supplied raw byte fields. It has no
    // observation clock or VRAM field: later transport must establish both
    // native sample provenance and a fresh independent actor GPU receipt.
    internal sealed class RamOnlyProjection {
        internal readonly ulong UsedMiB,AvailableMiB,CommitMiB;
        internal readonly bool AuthorizesDispatch=false,InventoryVerified=false,NativeEvidence=false;
        internal readonly string Decision="HOLD";
        internal RamOnlyProjection(ulong used,ulong available,ulong commit){
            UsedMiB=used;AvailableMiB=available;CommitMiB=commit;
        }
    }
    internal static bool TryProjectRamOnly(bool readOk,ulong totalPhys,ulong availPhys,
            ulong totalCommit,ulong availCommit,uint load,out RamOnlyProjection value){
        value=null;
        if(!readOk||totalPhys<8192*MiB||availPhys>totalPhys||totalCommit==0||
            availCommit>totalCommit||load>100)return false;
        // Validate subtraction first. Avoid adding MiB-1 to a raw byte count.
        ulong used=CeilMiB(totalPhys-availPhys),available=availPhys/MiB,commit=availCommit/MiB;
        if(used>RamCap-Margin||available<Margin||commit<Margin)return false;
        value=new RamOnlyProjection(used,available,commit);return true;
    }
    // A receiver-clock projection is still observation-only. The caller must
    // independently establish retained process pins and actor GPU provenance.
    internal sealed class TimedRamOnly {
        internal readonly long ObservedAtMs;
        internal readonly RamOnlyProjection Projection;
        internal readonly bool AuthorizesDispatch=false,InventoryVerified=false,NativeEvidence=false;
        internal readonly string Decision="HOLD";
        internal TimedRamOnly(long observedAt,RamOnlyProjection projection){
            ObservedAtMs=observedAt;Projection=projection;
        }
    }
    internal static bool TryCompleteRamOnlySample(long started,long finished,bool readOk,
            ulong totalPhys,ulong availPhys,ulong totalCommit,ulong availCommit,uint load,out TimedRamOnly value){
        value=null;RamOnlyProjection projection;
        // A crossed tick cannot be relabeled as fresh. No subtraction, retry
        // or renewal; both ticks must be from the same receiver clock.
        if(started<0||finished!=started||!TryProjectRamOnly(readOk,totalPhys,availPhys,totalCommit,availCommit,load,out projection))return false;
        value=new TimedRamOnly(started,projection);return true;
    }
    // Unwired source seam for a future separate observation-only canary.
    // Own one private receiver clock for the entire canary; no Reset/Restart
    // or caller-supplied timestamp exists. Supply NowMs to the future relay
    // after identity revalidation; crossing the sample tick must still HOLD.
    internal sealed class RamOnlyReceiverClock {
        readonly Stopwatch clock=Stopwatch.StartNew();
        internal long NowMs{get{return clock.ElapsedMilliseconds;}}
        internal TimedRamOnly Capture(){
            long started=NowMs;
            MemoryStatus raw=ReadMemory();
            long finished=NowMs;
            TimedRamOnly result;
            Check(TryCompleteRamOnlySample(started,finished,true,raw.TotalPhys,raw.AvailPhys,
                raw.TotalPageFile,raw.AvailPageFile,raw.Load,out result),"RAM-only observation HOLD");
            return result;
        }
    }
    static string ReadBounded(TextReader reader) {
        StringBuilder text=new StringBuilder();
        char[] chunk=new char[512];int count;
        while((count=reader.Read(chunk,0,chunk.Length))>0) {
            Check(text.Length+count<=OutputLimit,"GPU query output exceeded limit");
            text.Append(chunk,0,count);
        }
        return text.ToString();
    }
    static string Hex(byte[] value) {
        return BitConverter.ToString(value).Replace("-","").ToLowerInvariant();
    }
    static FileStream LockNvidia(string path) {
        Check(Path.GetFullPath(path)==path && Regex.IsMatch(path,@"\A[A-Za-z]:\\")
            && new DriveInfo(Path.GetPathRoot(path)).DriveType==DriveType.Fixed,"fixed GPU query path unavailable");
        FileInfo file=new FileInfo(path);
        Check(file.Exists && (file.Attributes&FileAttributes.ReparsePoint)==0,"direct GPU query executable required");
        for(DirectoryInfo dir=file.Directory;dir!=null;dir=dir.Parent)
            Check(dir.Exists && (dir.Attributes&FileAttributes.ReparsePoint)==0,"GPU query ancestor unavailable");
        FileStream stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        try {
            Check(stream.Length>0 && stream.Length<=16*1024*1024,"GPU query length outside bound");
            using(SHA256 sha=SHA256.Create())
                Check(Hex(sha.ComputeHash(stream))==NvidiaSHA,"installed GPU query digest changed");
            stream.Position=0;return stream;
        }catch{stream.Dispose();throw;}
    }
    // NVML needs ProgramFiles on this driver. Resolve from the OS known
    // folder, not the inherited process environment. Keep the child environment
    // narrowly allowlisted, and reject unexpected/reparse locations.
    internal static void ConfigureGpuEnvironment(ProcessStartInfo info) {
        string system=Environment.SystemDirectory;
        string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string programFiles=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Check(IntPtr.Size==8 && !String.IsNullOrEmpty(programFiles) &&
            String.Equals(programFiles,Path.Combine(Path.GetPathRoot(system),"Program Files"),StringComparison.OrdinalIgnoreCase) &&
            Path.GetFullPath(programFiles)==programFiles &&
            new DriveInfo(Path.GetPathRoot(programFiles)).DriveType==DriveType.Fixed,
            "system Program Files path unavailable");
        for(DirectoryInfo dir=new DirectoryInfo(programFiles);dir!=null;dir=dir.Parent)
            Check(dir.Exists && (dir.Attributes&FileAttributes.ReparsePoint)==0,"Program Files ancestor unavailable");
        info.EnvironmentVariables.Clear();
        info.EnvironmentVariables["SystemRoot"]=windows;
        info.EnvironmentVariables["WINDIR"]=windows;
        info.EnvironmentVariables["PATH"]=system;
        info.EnvironmentVariables["ProgramFiles"]=programFiles;
    }
    static ulong ReadVram() {
        string system=Environment.SystemDirectory;
        string path=Path.Combine(system,"nvidia-smi.exe");
        using(FileStream lease=LockNvidia(path))
        using(Process probe=new Process()) {
            ProcessStartInfo info=new ProcessStartInfo(path,NvidiaArgs);
            info.UseShellExecute=false;info.CreateNoWindow=true;
            info.RedirectStandardOutput=true;info.RedirectStandardError=true;
            info.WorkingDirectory=system;
            // Do not inherit caller's PATH, NVIDIA overrides or credentials.
            ConfigureGpuEnvironment(info);
            probe.StartInfo=info;
            bool started=false;
            Stopwatch clock=Stopwatch.StartNew();
            try {
                Check(probe.Start(),"GPU query did not start");started=true;
                Task<string> stdout=Task.Factory.StartNew(()=>ReadBounded(probe.StandardOutput));
                Task<string> stderr=Task.Factory.StartNew(()=>ReadBounded(probe.StandardError));
                Check(probe.WaitForExit(QueryDeadlineMs),"GPU query timed out");
                int remaining=QueryDeadlineMs-(int)clock.ElapsedMilliseconds;
                Check(remaining>0 && Task.WaitAll(new Task[]{stdout,stderr},remaining),
                      "GPU query capture deadline");
                Check(probe.ExitCode==0 && stderr.Result.Trim().Length==0,"GPU query failed");
                string text=stdout.Result.Trim();
                // One NVIDIA device only; ambiguous, hidden or multi-device output is HOLD.
                Match m=Regex.Match(text,@"\A[0-9]{1,3},\s*(?:NVIDIA\s+)?GeForce RTX 3060(?: Laptop GPU)?,\s*([0-9]{1,7})\z",
                    RegexOptions.CultureInvariant|RegexOptions.IgnoreCase);
                ulong vram;
                Check(m.Success && UInt64.TryParse(m.Groups[1].Value,NumberStyles.None,CultureInfo.InvariantCulture,out vram),
                      "GPU memory sample missing or ambiguous");
                return UInt64.Parse(m.Groups[1].Value,CultureInfo.InvariantCulture);
            } finally {
                // Own child only, never process-name termination.
                if(started && !probe.HasExited) {
                    probe.Kill();
                    Check(probe.WaitForExit(2000),"owned GPU query exit unconfirmed");
                }
            }
        }
    }
    internal static bool FitsSetupCeilings(ulong used,ulong available,ulong commit,ulong vram) {
        return used<=RamCap-Margin && available>=Margin && commit>=Margin && vram<=VramCap;
    }
    // Fresh paired sample every call. The fixed 4800 cap is conservative for
    // both display states; reported limits cannot establish job completeness.
    public static Observation RequireFreshSetup() {
        Stopwatch clock=Stopwatch.StartNew();
        MemoryStatus before=ReadMemory();
        ulong vram=ReadVram();
        MemoryStatus after=ReadMemory();
        Check(before.TotalPhys==after.TotalPhys && clock.ElapsedMilliseconds<FreshDeadlineMs,
              "host sample changed or expired");
        ulong used=Math.Max(CeilMiB(before.TotalPhys-before.AvailPhys),CeilMiB(after.TotalPhys-after.AvailPhys));
        ulong available=Math.Min(before.AvailPhys,after.AvailPhys)/MiB;
        ulong commit=Math.Min(before.AvailPageFile,after.AvailPageFile)/MiB;
        Check(FitsSetupCeilings(used,available,commit,vram),"disposable service setup resource HOLD");
        return new Observation(used,available,commit,vram,clock.ElapsedMilliseconds);
    }
}
