// Source-only normal actor IPC client. No Main, native launch or privilege.
// First-instance local server is independently pinned native normal parent.
using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using P=FixtureW3BParentConsent;
internal static class NormalSamplingActorIpcDraft {
    const uint ClientAccess=0x00100183;static readonly IntPtr Invalid=new IntPtr(-1);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetNamedPipeHandleState(SafeFileHandle pipe,ref uint mode,IntPtr max,IntPtr timeout);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(SafeFileHandle pipe,out uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]static extern bool GetNamedPipeHandleStateW(SafeFileHandle pipe,out uint mode,IntPtr instances,IntPtr max,IntPtr timeout,IntPtr user,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ReadFile(SafeFileHandle pipe,byte[] buf,uint size,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool WriteFile(SafeFileHandle pipe,byte[] buf,uint size,out uint written,IntPtr overlap);
    static void Check(bool yes){if(!yes)throw new InvalidOperationException("normal sampling IPC HOLD");}
    static bool Hex(string value,int length){return value!=null&&value.Length==length&&Regex.IsMatch(value,@"\A[0-9a-f]+\z")&&value!=new string('0',length);}
    static string N(ulong value){return value.ToString(CultureInfo.InvariantCulture);}
    static string N(long value){Check(value>=0);return value.ToString(CultureInfo.InvariantCulture);}
    static bool Frame(string text){if(text==null||text.Length<2||text.Length>512||text[text.Length-1]!='\n')return false;for(int i=0;i<text.Length-1;i++)if(text[i]<32||text[i]>126)return false;return true;}
    internal static string ParseChallenge(string text,string run,string manifest,P.Pin parent,P.Pin actor){
        Check(Hex(run,32)&&Hex(manifest,64)&&parent!=null&&actor!=null&&!parent.High&&!actor.High&&parent.Pid!=actor.Pid&&parent.Session==actor.Session&&parent.Sid==actor.Sid);
        string prefix="SAMPLE-CHALLENGE "+run+" "+manifest+" "+N((ulong)parent.Pid)+" "+N(parent.Birth)+" "+N((ulong)actor.Pid)+" "+N(actor.Birth)+" ";
        Check(Frame(text)&&text.Length==prefix.Length+65&&text.StartsWith(prefix,StringComparison.Ordinal));string nonce=text.Substring(prefix.Length,64);Check(Hex(nonce,64));return text.Substring("SAMPLE-CHALLENGE".Length,text.Length-"SAMPLE-CHALLENGE".Length-1);
    }
    internal static string Phase(int round){Check(round>=1&&round<=3);return round==1?"PRE":round==2?"POST-UAC":"POST-SHIM";}
    internal static void RequireGet(string text,string suffix,int round,int previous){
        Check(suffix!=null&&suffix.Length>0&&previous>=0&&previous<=241&&((round==1&&previous==0)||(round>1&&previous>0))&&Frame(text)&&text=="SAMPLE-GET"+suffix+" "+Phase(round)+" "+N((long)round)+" "+N((long)previous)+"\n");
    }
    internal static void RequireStop(string text,string suffix){Check(suffix!=null&&suffix.Length>0&&Frame(text)&&text=="SAMPLE-STOP"+suffix+" 4\n");}
    internal static string Live(string suffix,int round,NormalSamplingLiveSnapshot sample,int previous,long previousStart,long transfer){
        NormalSamplingLiveSnapshot.RequireFresh(sample,previous,previousStart,transfer);string frame="SAMPLE-LIVE"+suffix+" "+Phase(round)+" "+N((long)round)+" "+N((long)sample.Sequence)+" "+N(sample.StartedMs)+" "+N(sample.ElapsedMs)+" "+N(sample.AgeMs)+" "+N(sample.PeakRamMiB)+" "+N(sample.PeakVramMiB)+" "+N(sample.MinimumAvailableMiB)+" "+N(sample.MinimumCommitMiB)+" HOLD 0 0\n";
        Check(Frame(frame));return frame;
    }
    internal static string Final(string suffix,NormalSamplingWatchdog.Report report,NormalSamplingLiveSnapshot last,long transfer){
        Check(report!=null&&last!=null&&report.ObservationOK&&report.WatchdogExited&&report.Failure==null&&report.Decision=="HOLD"&&!report.AuthorizesDispatch&&!report.InventoryVerified&&
            report.Samples>=3&&report.Samples>=last.Sequence&&report.Samples<=241&&report.ElapsedMs>=4000&&report.ElapsedMs>=last.ElapsedMs&&report.ElapsedMs<240000&&
            report.LastSampleAgeMs>=0&&report.LastSampleAgeMs<5000&&transfer>=0&&transfer<5000&&report.LastSampleAgeMs<5000-transfer&&
            report.ElapsedMs-report.LastSampleAgeMs>=last.StartedMs&&report.SampledPeakRamMiB>=last.PeakRamMiB&&report.SampledPeakVramMiB>=last.PeakVramMiB&&
            report.MinimumAvailableMiB<=last.MinimumAvailableMiB&&report.MinimumCommitMiB<=last.MinimumCommitMiB&&ServiceHostGuard.FitsSetupCeilings(report.SampledPeakRamMiB,report.MinimumAvailableMiB,report.MinimumCommitMiB,report.SampledPeakVramMiB));
        string frame="SAMPLE-FINAL"+suffix+" 4 "+N((long)report.Samples)+" "+N((long)report.Samples)+" "+N(report.ElapsedMs)+" "+N(report.LastSampleAgeMs)+" "+N(report.SampledPeakRamMiB)+" "+N(report.SampledPeakVramMiB)+" "+N(report.MinimumAvailableMiB)+" "+N(report.MinimumCommitMiB)+" 1 1 0 HOLD 0 0\n";Check(Frame(frame));return frame;
    }
    // After FINAL only the exact existing connection's clean broken-pipe
    // close is accepted. No data, zero-length message or other error is valid.
    internal static int FinalCloseRead(bool ok,uint count,int error){
        if(ok||count!=0)throw new InvalidOperationException("unexpected data after sample FINAL");
        if(error==109)return 1;if(error==232)return 0;throw new InvalidOperationException("sample FINAL pipe close unverified");
    }
    // One retained channel; no reopen/retry or arbitrary requests. Caller
    // retains parent process handle independently of pipe and manifest.
    internal static void Exchange(FixtureW3BManifestV2 manifest,NormalSamplingActorDraft actor,SafeWaitHandle independentParentHandle,P.Pin independentParent){
        Check(manifest!=null&&actor!=null&&independentParentHandle!=null&&!independentParentHandle.IsClosed&&!independentParentHandle.IsInvalid&&independentParent!=null);
        bool retained=false;SafeFileHandle pipe=null;var whole=Stopwatch.StartNew();P.Pin self=actor.Identity;
        try{
            independentParentHandle.DangerousAddRef(ref retained);Check(retained);IntPtr parent=independentParentHandle.DangerousGetHandle();Check(parent!=IntPtr.Zero&&parent!=Invalid);
            Check(!self.High&&!independentParent.High&&self.Sid==independentParent.Sid&&self.Session==independentParent.Session&&self.Pid!=independentParent.Pid&&
                String.Equals(independentParent.Image,manifest.BootstrapImage,StringComparison.Ordinal)&&String.Equals(self.Image,manifest.Image,StringComparison.Ordinal));
            Action pins=delegate{manifest.Verify();Check(P.Same(independentParent,P.Observe(parent,manifest.BootstrapImage,false,self.Sid)));using(Process current=Process.GetCurrentProcess())Check(P.Same(self,P.Observe(current.Handle,manifest.Image,false,self.Sid)));manifest.Verify();};
            pins();actor.RequireSamplingHealthy();pipe=CreateFileW(@"\\.\pipe\aios-w3b-sampling-"+manifest.Run,ClientAccess,0,IntPtr.Zero,3,0x00110000,IntPtr.Zero);Check(!pipe.IsInvalid);uint mode=3;Check(SetNamedPipeHandleState(pipe,ref mode,IntPtr.Zero,IntPtr.Zero));
            Action peer=delegate{Check(whole.ElapsedMilliseconds<240000);uint actual,observedMode;Check(GetNamedPipeServerProcessId(pipe,out actual)&&actual==independentParent.Pid&&GetNamedPipeHandleStateW(pipe,out observedMode,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0)&&(observedMode&3)==3);pins();Check(GetNamedPipeServerProcessId(pipe,out actual)&&actual==independentParent.Pid);};
            // Wait between phases under continuous watchdog. Only same-handle
            // nonblocking reads, never reconnect; a failure closes the gate.
            Func<string> read=delegate{byte[] b=new byte[512];while(whole.ElapsedMilliseconds<240000){actor.RequireSamplingHealthy();uint n;bool ok=ReadFile(pipe,b,(uint)b.Length,out n,IntPtr.Zero);
                if(ok){Check(n>0&&n<=512);for(int i=0;i<n;i++)Check(b[i]==10||(b[i]>=32&&b[i]<=126));string frame=Encoding.ASCII.GetString(b,0,(int)n);Check(Frame(frame));return frame;}
                Check(n==0&&Marshal.GetLastWin32Error()==232);Thread.Sleep(25);
            }Check(false);return null;};
            Action<string,Stopwatch,long,bool> write=delegate(string frame,Stopwatch phaseClock,long age,bool live){peer();Check(Frame(frame)&&phaseClock.ElapsedMilliseconds<5000&&(age<0||age<5000-phaseClock.ElapsedMilliseconds));byte[] b=Encoding.ASCII.GetBytes(frame);uint n;if(live)actor.RequireSamplingHealthy();Check(phaseClock.ElapsedMilliseconds<5000&&(age<0||age<5000-phaseClock.ElapsedMilliseconds)&&WriteFile(pipe,b,(uint)b.Length,out n,IntPtr.Zero)&&n==b.Length&&phaseClock.ElapsedMilliseconds<5000&&(age<0||age<5000-phaseClock.ElapsedMilliseconds));};
            string challenge=read();var clock=Stopwatch.StartNew();peer();string suffix=ParseChallenge(challenge,manifest.Run,manifest.ManifestSha256,independentParent,self);write("SAMPLE-READY"+suffix+"\n",clock,-1,true);
            int previous=0;long previousStart=-1;NormalSamplingLiveSnapshot last=null;
            for(int round=1;round<=3;round++){
                string request=read();clock=Stopwatch.StartNew();peer();RequireGet(request,suffix,round,previous);
                int remaining=(int)Math.Min(4000,4500-clock.ElapsedMilliseconds);Check(remaining>0);last=actor.WaitForFreshLive(previous,remaining);peer();
                string response=Live(suffix,round,last,previous,previousStart,clock.ElapsedMilliseconds);write(response,clock,last.AgeMs,true);previous=last.Sequence;previousStart=last.StartedMs;
            }
            string stop=read();clock=Stopwatch.StartNew();peer();RequireStop(stop,suffix);var report=actor.StopAndReportNormalObservation();peer();write(Final(suffix,report,last,clock.ElapsedMilliseconds),clock,report.LastSampleAgeMs,false);
            var closeClock=Stopwatch.StartNew();bool closed=false;byte[] extra=new byte[512];
            while(closeClock.ElapsedMilliseconds<5000&&whole.ElapsedMilliseconds<240000){uint n;bool ok=ReadFile(pipe,extra,(uint)extra.Length,out n,IntPtr.Zero);int error=ok?0:Marshal.GetLastWin32Error();
                if(FinalCloseRead(ok,n,error)==1){pins();Check(closeClock.ElapsedMilliseconds<5000&&whole.ElapsedMilliseconds<240000);closed=true;break;}
                peer();Thread.Sleep(25);
            }Check(closed);
            // Observation-only result. Actor claims neither native shim exit,
            // resource authority, active inventory, nor cleanup verification.
        }catch(Exception){actor.AbortObservation();throw;}
        finally{if(pipe!=null)pipe.Dispose();if(retained)independentParentHandle.DangerousRelease();}
    }
}
