// Source-only W3-B stage-only operations wiring; no Main/UAC/launcher.
// Requires separately approved protected W3-B manifest + authenticated
// controller/peer + host watchdog. No services, control events, sessions,
// client or model processes are launched. Preserve uncertain ownership.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using E=FixtureW3BStageEvidence;
using C=FixtureW3BStageControl;

internal sealed partial class W3BProtectedBoundaryDraft {
    internal sealed class OuterStageAdapter : C.Operations {
        readonly string run,client,broker,manifestHash,binaryHash,common;
        readonly uint controllerPid;readonly ulong controllerBirth;
        readonly Action requirePeer;
        readonly ServiceFixtureWatchdog watchdog;
        // Private, uncalled lifecycle seam. A future concrete protected child
        // must own authenticated phase IPC and the original observation window.
        // Nested checks do not advance the mandatory 28 outer CURRENT checks.
        interface LifecycleObservations : C.PhaseObservations {
            void RequireNestedCurrent();
        }
        readonly LifecycleObservations lifecycle;
        RecoveryRootDraft recovery;
        DisposableDeniedAccount account;
        FixedStageHost stage;
        W3BProtectedBoundaryDraft boundary;
        StageIntentJournal stageJournal;
        E.Binding binding;
        E evidence;
        RecoveryRootDraft.VerifiedAccountArchive archive;
        string denied;
        bool accountRemoved,stageRemoved,stageAttempted,stagePinned;
        internal sealed class Report {
            internal readonly C.Result Control;
            internal readonly bool HandlesClosed,Complete,ManualStageInspectionRequired,AuthorizesDispatch=false,InventoryVerified=false,NativeEvidence=false;
            internal readonly string StageJournalPath,StageJournalSha256,StageEvidencePath,AccountArchivePath,AccountArchiveSha256;
            internal Report(C.Result result,bool closed,bool stageUncertain,string journalPath,string journalHash,string stagePath,string accountPath,string accountHash){
                Control=result;HandlesClosed=closed;ManualStageInspectionRequired=stageUncertain;StageJournalPath=journalPath;StageJournalSha256=journalHash;StageEvidencePath=stagePath;
                AccountArchivePath=accountPath;AccountArchiveSha256=accountHash;
                Complete=result!=null&&result.Complete&&closed&&journalHash!=null&&accountHash!=null;
            }
        }
        OuterStageAdapter(string r,string expectedSid,uint pid,ulong birth,string manifestSha,string fixtureSha,Action peer,ServiceFixtureWatchdog monitor,LifecycleObservations observation){
            Check(r!=null&&Regex.IsMatch(r,@"\A[0-9a-f]{32}\z")&&r!=new String('0',32)&&pid>0&&birth>0&&peer!=null&&((monitor!=null)!=(observation!=null))&&
                Regex.IsMatch(manifestSha??"",@"\A[0-9a-f]{64}\z")&&Regex.IsMatch(fixtureSha??"",@"\A[0-9a-f]{64}\z"),"independent W3-B launch pins required");
            run=r;client=expectedSid;controllerPid=pid;controllerBirth=birth;manifestHash=manifestSha;binaryHash=fixtureSha;broker=ServiceSid(r);
            requirePeer=peer;watchdog=monitor;lifecycle=observation;common=CommonRoot();
        }
        // No production/launcher caller exists. Future reviewed Main must own
        // human manifest consent, watchdog lifetime and authenticated peer;
        // it must not infer native proof from an exit code or this report.
        internal static Report Execute(string run,string expectedClientSid,uint controllerPid,ulong controllerBirth,
            string independentlyPinnedManifestSha,string independentlyPinnedFixtureSha,Action requireAuthenticatedPeer,ServiceFixtureWatchdog watchdog){
            return ExecuteCore(run,expectedClientSid,controllerPid,controllerBirth,independentlyPinnedManifestSha,independentlyPinnedFixtureSha,requireAuthenticatedPeer,watchdog,null);
        }
        // Only the legacy null-observer caller exists. Do not expose this
        // overload until a distinct manifest, concrete retained high-child
        // entry, authenticated protocol and authorized native preflight exist.
        static Report ExecuteCore(string run,string expectedClientSid,uint controllerPid,ulong controllerBirth,
            string independentlyPinnedManifestSha,string independentlyPinnedFixtureSha,Action requireAuthenticatedPeer,ServiceFixtureWatchdog watchdog,LifecycleObservations observation){
            var ops=new OuterStageAdapter(run,expectedClientSid,controllerPid,controllerBirth,independentlyPinnedManifestSha,independentlyPinnedFixtureSha,requireAuthenticatedPeer,watchdog,observation);
            C.Result result=null;bool closed=true;string journalPath=null,journalHash=null,stagePath=null,accountPath=null,accountHash=null;
            try{
                result=observation==null?C.Run(ops):C.RunWithObservationSchedule(ops,observation);
                if(ops.stageJournal!=null){journalPath=ops.stageJournal.PathName;if(result.Complete)journalHash=ops.stageJournal.FinalHash;}
                if(ops.binding!=null)stagePath=ops.binding.ArchiveRoot;
                if(ops.archive!=null){accountPath=ops.archive.PathName;if(result.Complete)accountHash=ops.archive.ManifestHash;}
            }finally{
                // Release retained handles only. No implicit stage cleanup or
                // account removal; contract performed exact owned cleanup.
                if(ops.stageJournal!=null)try{ops.stageJournal.Dispose();}catch(Exception){closed=false;}
                if(ops.boundary!=null)try{ops.boundary.Dispose();}catch(Exception){closed=false;}
                if(ops.stage!=null)try{ops.stage.Dispose();}catch(Exception){closed=false;}
                if(ops.account!=null)try{ops.account.Dispose();}catch(Exception){closed=false;}
                if(ops.recovery!=null)try{ops.recovery.Dispose();}catch(Exception){closed=false;}
            }
            return new Report(result,closed,C.RequiresManualStageInspection(result,ops.stageAttempted),journalPath,journalHash,stagePath,accountPath,accountHash);
        }
        void RequireController(){
            Check(Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE")==run&&CommonRoot()==common,"approved run/common root changed");
            FixtureElevatedTelemetry.RequireCurrentHigh(client);
            FT c=new FT(),e=new FT(),k=new FT(),u=new FT();IntPtr self=GetCurrentProcess();
            Check(GetProcessId(self)==controllerPid&&GetProcessTimes(self,out c,out e,out k,out u)&&c.Value==controllerBirth,"controller identity changed");
        }
        void Fresh(){
            RequireController();requirePeer();
            if(lifecycle==null){watchdog.RequireHealthy();ServiceHostGuard.RequireFreshSetup();}
            else lifecycle.RequireNestedCurrent(); // no additional high GPU sensor
            requirePeer();RequireController();
            if(lifecycle==null)watchdog.RequireHealthy();else lifecycle.RequireNestedCurrent();
        }
        string FixedPath(string prefix){
            Check(prefix=="AIOSGovernorFixture-"||prefix=="AIOSGovernorServiceEvidence-"||prefix=="AIOSGovernorAccountJournal-"||
                prefix=="AIOSGovernorAccountEvidence-"||prefix=="AIOSGovernorStageEvidence-"||prefix=="AIOSGovernorStageJournal-","unknown fixture namespace");
            return Path.Combine(common,prefix+run);
        }
        void Absent(string prefix){
            uint attrs=GetFileAttributesW(FixedPath(prefix));int error=Marshal.GetLastWin32Error();
            Check(attrs==UInt32.MaxValue&&error==2,"exact fixture path absence unknown");
        }
        void NoServiceOrProcess(){
            Check(ServiceError(run)==1060&&PipeError(run)==2,"exact service/pipe absence unknown");
            Absent("AIOSGovernorServiceEvidence-");
            Check(NoFixtureImagePath(Path.Combine(FixedPath("AIOSGovernorFixture-"),"fixture.exe")),"run-scoped image process observed");
        }
        void Journal(){
            Check(recovery!=null&&!recovery.SourceRemoved&&DisposableDeniedAccount.ObserveJournalIdentity(run)==recovery.JournalIdentity,"account journal pin changed");
        }
        void AccountAbsent(){Check(AccountStatus(run)==2221,"account absence unverified");}
        void AccountUnlaunched(){
            RequireController();Journal();NoServiceOrProcess();
            Check(account!=null&&denied!=null&&denied!=client&&account.Sid==denied,"retained account SID mismatch");
            account.VerifyUnlaunchedAccount(denied,recovery.JournalIdentity);
        }
        void StageGone(){Absent("AIOSGovernorFixture-");NoServiceOrProcess();}
        public void RequireFreshPreflight(C.PreflightFor next){
            Fresh();NoServiceOrProcess();
            switch(next){
                case C.PreflightFor.RecoveryRoot:
                    AccountAbsent();Absent("AIOSGovernorFixture-");Absent("AIOSGovernorAccountJournal-");Absent("AIOSGovernorAccountEvidence-");
                    Absent("AIOSGovernorStageEvidence-");Absent("AIOSGovernorStageJournal-");break;
                case C.PreflightFor.AccountCreate:
                    AccountAbsent();Journal();Absent("AIOSGovernorFixture-");Absent("AIOSGovernorAccountEvidence-");
                    Absent("AIOSGovernorStageEvidence-");Absent("AIOSGovernorStageJournal-");break;
                case C.PreflightFor.StageCreate:
                    AccountUnlaunched();Absent("AIOSGovernorFixture-");Absent("AIOSGovernorAccountEvidence-");
                    Absent("AIOSGovernorStageEvidence-");Absent("AIOSGovernorStageJournal-");break;
                case C.PreflightFor.StageEvidence:
                    AccountUnlaunched();Check(stage!=null&&stageJournal!=null,"retained stage required");
                    stageJournal.VerifyPinsStillOwned();Absent("AIOSGovernorAccountEvidence-");Absent("AIOSGovernorStageEvidence-");break;
                case C.PreflightFor.AccountArchive:
                    Check(stageRemoved&&accountRemoved&&account==null&&stageJournal!=null,"verified removals required");
                    AccountAbsent();StageGone();Journal();Absent("AIOSGovernorAccountEvidence-");break;
                case C.PreflightFor.StageEvidenceFinalize:
                    Check(stageRemoved&&accountRemoved&&archive!=null&&recovery.SourceRemoved,"account-only archive required");
                    AccountAbsent();StageGone();Absent("AIOSGovernorAccountJournal-");
                    archive.VerifyAccountOnlyFor(run,denied,controllerPid,controllerBirth);stageJournal.VerifyFinal();break;
                default:throw new InvalidOperationException("unknown W3-B preflight phase");
            }
            Fresh();
        }
        public void CreateRecoveryRoot(){recovery=RecoveryRootDraft.Create(run);}
        public void CreateAccount(){account=DisposableDeniedAccount.Create(run,recovery.JournalIdentity);denied=account.Sid;Check(denied!=client,"disposable account differs");}
        public void VerifyAccount(){AccountUnlaunched();Absent("AIOSGovernorFixture-");}
        public void CreateStage(){
            AccountUnlaunched();Check(!stageAttempted,"stage creation already attempted");
            // Constructor only prepares fixed embedded runspace; no stage
            // mutation until separately journaled intent precedes Stage().
            stage=new FixedStageHost(run,broker,client,denied,binaryHash);
            binding=new E.Binding(run,common,recovery.JournalIdentity,client,denied,broker,controllerPid,controllerBirth,manifestHash,binaryHash);
            boundary=new W3BProtectedBoundaryDraft(binding,stage,Fresh,delegate{return archive;});
            stageJournal=new StageIntentJournal(boundary);stageJournal.RecordIntent();
            stageAttempted=true;
            // Partial Stage() / journal pin failure: preserved intent is not
            // crash recovery proof. No repeat Stage or inferred stage cleanup.
            // Only independent manual inspection of exact durable intent can
            // establish any residual ownership; do not authorize W4.
            stage.Stage();stageJournal.RecordVerifiedPins();stagePinned=true;
        }
        public void VerifyStage(){AccountUnlaunched();stageJournal.VerifyPinsStillOwned();NoServiceOrProcess();}
        public void RecordVerifiedStageEvidence(){evidence=E.Prepare(binding,boundary);evidence.RecordBeforeCleanup();}
        public void VerifyNoLaunchAndRecordAccountCleanup(){
            // Safe owned account-only cleanup after resource/peer loss does not
            // assume a possibly partial stage is absent or delete any stage.
            AccountUnlaunched();account.CleanupOwnedProcess();
            Check(account.ProcessCleanupVerified&&account.Pid==0&&account.Birth==0,"zero launch cleanup not verified");
        }
        public void RemoveOwnedAccount(){
            RequireController();Journal();NoServiceOrProcess();
            Check(account!=null&&account.Sid==denied&&account.ProcessCleanupVerified&&account.Pid==0&&account.Birth==0,"owned account cleanup pin missing");
            account.RemoveVerifiedAccount();Check(account.AccountRemoved,"owned account removal unverified");accountRemoved=true;
            var exact=account;account=null;exact.Dispose();
        }
        public void VerifyAccountAndServiceAbsent(){RequireController();Check(accountRemoved,"account removal not observed");AccountAbsent();NoServiceOrProcess();Journal();Absent("AIOSGovernorAccountEvidence-");}
        public void RemoveOwnedStage(){
            RequireController();Check(accountRemoved&&stagePinned&&stage!=null&&evidence!=null&&stageJournal!=null,"stage ownership/evidence missing");
            AccountAbsent();NoServiceOrProcess();Journal();
            stageJournal.RecordRemoveIntent();evidence.VerifyReadyForCleanup();
            stage.Cleanup();stageRemoved=true;
        }
        public void VerifyStageAndServiceAbsent(){
            RequireController();Check(stageRemoved&&accountRemoved,"owned stage removal not observed");
            AccountAbsent();StageGone();Journal();stageJournal.RecordRemoved();
        }
        public void ArchiveAccountOnly(){
            Check(stageRemoved&&accountRemoved&&account==null,"owned cleanup prerequisites missing");
            archive=recovery.ArchiveCompleteAndCleanup(denied,controllerPid,controllerBirth,0,0);
            Check(recovery.SourceRemoved&&archive!=null,"account archive missing");
            archive.VerifyAccountOnlyFor(run,denied,controllerPid,controllerBirth);
        }
        public void FinalizeStageEvidence(){stageJournal.VerifyFinal();evidence.FinalizeAfterCleanup();}
        public void VerifyFinalEvidence(){
            Fresh();Check(stageRemoved&&accountRemoved&&recovery.SourceRemoved,"final cleanup incomplete");
            archive.VerifyAccountOnlyFor(run,denied,controllerPid,controllerBirth);stageJournal.VerifyFinal();evidence.VerifyFinalEvidence();
            AccountAbsent();StageGone();Absent("AIOSGovernorAccountJournal-");Fresh();
        }
    }
}
