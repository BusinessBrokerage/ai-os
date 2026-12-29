// Source-only orchestration of the one approved disposable Windows canary.
// No Main, UAC, arbitrary process/command, admission or release promotion.
// Main independently verifies the approved manifest and its running image,
// obtains the exact UAC/process pins, and establishes the fixed bridge.
using System;
using System.Collections.Generic;

internal static class FixtureControllerOuter {
    internal sealed class Report {
        public readonly string Run,StoreId,ServiceArchive,AccountArchive,JournalIdentity;
        public readonly string[] Failures;
        public readonly ServiceFixtureWatchdog.Report Resources;
        public readonly WindowsServiceStoreObserver.Observation[] Store;
        public readonly bool FixtureVerified,CleanupVerified,Completed;
        public readonly bool ModelInvoked=false,AuthorizesDispatch=false,InventoryVerified=false;
        public readonly string Decision="HOLD";
        public readonly bool StageAttempted,ServiceCreateAttempted,ServiceAbsent,AccountAbsent,PositiveLaunchUnresolved,PositiveAbortExitVerified;
        public readonly uint BrokerPid,DeniedPid,PositivePid;
        public readonly ulong BrokerBirth,DeniedBirth,PositiveBirth;
        internal Report(string run,string store,string serviceArchive,string accountArchive,string journalIdentity,List<string> failures,
            ServiceFixtureWatchdog.Report resources,WindowsServiceStoreObserver.Observation[] storeObservations,bool verified,bool cleaned,bool stageAttempted,bool serviceAttempted,bool serviceAbsent,
            bool accountAbsent,bool positiveUnresolved,bool positiveAbort,uint brokerPid,ulong brokerBirth,uint deniedPid,ulong deniedBirth,uint positivePid,ulong positiveBirth){
            Run=run;StoreId=store;ServiceArchive=serviceArchive;AccountArchive=accountArchive;JournalIdentity=journalIdentity;
            Failures=failures.ToArray();Resources=resources;Store=storeObservations==null?null:(WindowsServiceStoreObserver.Observation[])storeObservations.Clone();
            FixtureVerified=verified;CleanupVerified=cleaned;
            Completed=verified&&cleaned&&Store!=null&&Store.Length==3&&failures.Count==0&&resources!=null&&resources.ObservationOK&&resources.WatchdogExited;
            StageAttempted=stageAttempted;ServiceCreateAttempted=serviceAttempted;ServiceAbsent=serviceAbsent;AccountAbsent=accountAbsent;
            PositiveLaunchUnresolved=positiveUnresolved;PositiveAbortExitVerified=positiveAbort;
            BrokerPid=brokerPid;BrokerBirth=brokerBirth;DeniedPid=deniedPid;DeniedBirth=deniedBirth;PositivePid=positivePid;PositiveBirth=positiveBirth;
        }
    }
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    // No raw exceptions, key material, external data, or model content.
    static void Failed(List<string> failures,string stage,Exception error){failures.Add(stage+":"+error.GetType().Name);}
    static void Attempt(List<string> failures,string stage,Action action){try{action();}catch(Exception error){Failed(failures,stage,error);}}
    // First recorded failure only: later cleanup findings must not hide the
    // initiating fault. Translate exact static stage names into bounded exit
    // codes; arbitrary text, exception details, and unknown stages are never
    // returned through the cross-elevation diagnostic.
    internal static FixtureNativePhase FirstFailurePhase(string[] failures){
        if(failures==null||failures.Length==0||failures[0]==null)return FixtureNativePhase.outer_incomplete;
        string first=failures[0];int colon=first.IndexOf(':');
        string stage=colon<0?first:first.Substring(0,colon);
        switch(stage){
            case "bridge-authentication":return FixtureNativePhase.outer_bridge_authentication;
            case "watchdog-start":return FixtureNativePhase.outer_watchdog_start;
            case "recovery-root":return FixtureNativePhase.outer_recovery_root;
            case "account-create":return FixtureNativePhase.outer_account_create;
            case "stage-create":return FixtureNativePhase.outer_stage_create;
            case "control-create":return FixtureNativePhase.outer_control_create;
            case "service-create":return FixtureNativePhase.outer_service_create;
            case "fixed-exchange":return FixtureNativePhase.outer_fixed_exchange;
            case "service-stop-delete":return FixtureNativePhase.outer_service_stop_delete;
            case "service-cleanup-receipt":return FixtureNativePhase.outer_service_cleanup_receipt;
            case "account-remove":return FixtureNativePhase.outer_account_remove;
            case "service-archive":return FixtureNativePhase.outer_service_archive;
            case "account-journal-archive":return FixtureNativePhase.outer_account_journal_archive;
            case "stage-remove":return FixtureNativePhase.outer_stage_remove;
            case "bridge-close":return FixtureNativePhase.outer_bridge_close;
            case "positive-abort-exit":return FixtureNativePhase.outer_positive_abort_exit;
            case "positive-handle-close":return FixtureNativePhase.outer_positive_handle_close;
            case "positive-launch-unresolved":return FixtureNativePhase.outer_positive_launch_unresolved;
            case "denied-process-cleanup":return FixtureNativePhase.outer_denied_process_cleanup;
            case "owned-service-reconcile":return FixtureNativePhase.outer_owned_service_reconcile;
            case "service-handle-close":return FixtureNativePhase.outer_service_handle_close;
            case "service-absence-unresolved":return FixtureNativePhase.outer_service_absence_unresolved;
            case "owned-account-remove":return FixtureNativePhase.outer_owned_account_remove;
            case "account-handle-close":return FixtureNativePhase.outer_account_handle_close;
            case "account-absence-unresolved":return FixtureNativePhase.outer_account_absence_unresolved;
            case "control-handle-close":return FixtureNativePhase.outer_control_handle_close;
            case "stage-handle-close":return FixtureNativePhase.outer_stage_handle_close;
            case "recovery-handle-close":return FixtureNativePhase.outer_recovery_handle_close;
            case "watchdog-stop":return FixtureNativePhase.outer_watchdog_stop;
            case "watchdog-close":return FixtureNativePhase.outer_watchdog_close;
            case "opt-in-restore":return FixtureNativePhase.outer_opt_in_restore;
            case "final-evidence-seal":return FixtureNativePhase.outer_final_evidence_seal;
            default:return FixtureNativePhase.outer_incomplete;
        }
    }
    static string ServiceSid(string run){
        byte[] digest;
        using(System.Security.Cryptography.SHA1 sha=System.Security.Cryptography.SHA1.Create())
            digest=sha.ComputeHash(System.Text.Encoding.Unicode.GetBytes(("AIOSGovernorFixture-"+run).ToUpperInvariant()));
        string sid="S-1-5-80";
        for(int i=0;i<5;i++){
            int p=i*4;uint n=(uint)digest[p]|((uint)digest[p+1]<<8)|((uint)digest[p+2]<<16)|((uint)digest[p+3]<<24);
            sid+="-"+n.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        return sid;
    }
    public static Report RunController(FixtureUacLaunch launch,FixtureElevationBridge bridge,string manifestHash){
        Check(launch!=null&&bridge!=null,"reviewed launcher and bridge required");
        string run=launch.RunId,store=launch.StoreId,fixtureHash=launch.ExpectedFixtureSha256;
        FixtureElevationBridge.Pin parent=launch.ParentPin,controller=launch.ControllerPin;
        Check(parent!=null&&controller!=null&&!parent.Elevated&&controller.Elevated&&parent.Sid==controller.Sid&&parent.Pid!=controller.Pid,"independent same-account UAC pins required");
        string clientSid=parent.Sid,brokerSid=ServiceSid(run),deniedSid=null;
        List<string> failures=new List<string>();
        ServiceFixtureWatchdog watchdog=null;ServiceFixtureWatchdog.Report resources=null;
        RecoveryRootDraft recovery=null;DisposableDeniedAccount account=null;
        FixedStageHost stage=null;AiosGovernorServiceControl control=null;OwnedFixtureService service=null;
        ObservedPositiveChild positive=null;FixtureLiveExchange.Result exchange=null;
        bool optedIn=false,accountAttempted=false,stageAttempted=false,serviceAttempted=false;
        bool accountAbsent=false,serviceAbsent=false,positiveMayExist=false,positiveAbort=false;
        bool serviceCleanupAttempted=false,accountRemovalAttempted=false;
        bool fixtureVerified=false,stageRemoved=false,serviceArchiveComplete=false,accountArchiveComplete=false;
        uint brokerPid=0,deniedPid=0,positivePid=0;ulong brokerBirth=0,deniedBirth=0,positiveBirth=0;
        string serviceArchive=null,accountArchive=null,journalIdentity=null;
        ServiceEvidenceArchiveDraft.VerifiedArchive archive=null;
        RecoveryRootDraft.VerifiedAccountArchive accountEvidence=null;
        string previousOptIn=null;string step="bridge-authentication";
        try{
            // Exact bridge READY/HELLO handshake occurs before even a recovery
            // directory is created. Main must not duplicate these frames.
            launch.VerifyLive();bridge.ControllerReady();bridge.ControllerWaitHello();launch.VerifyLive();
            step="watchdog-start";watchdog=ServiceFixtureWatchdog.Begin();watchdog.RequireHealthy();
            previousOptIn=Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE");
            Check(previousOptIn==null||previousOptIn==run,"another fixture opt-in already present");
            // Only the already manifest-bound and authenticated run. This is
            // not independent approval; Main must establish that beforehand.
            Environment.SetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE",run);optedIn=true;
            Action requireFresh=delegate{watchdog.RequireHealthy();launch.VerifyLive();};
            step="recovery-root";requireFresh();recovery=RecoveryRootDraft.Create(run);journalIdentity=recovery.JournalIdentity;
            step="account-create";requireFresh();accountAttempted=true;
            account=DisposableDeniedAccount.Create(run,journalIdentity);
            deniedSid=account.Sid;Check(deniedSid!=clientSid,"distinct standard account required");
            step="stage-create";requireFresh();stage=new FixedStageHost(run,brokerSid,clientSid,deniedSid,fixtureHash);
            stageAttempted=true;stage.Stage();
            step="control-create";requireFresh();control=new AiosGovernorServiceControl(run,brokerSid,clientSid,deniedSid);
            step="service-create";requireFresh();serviceAttempted=true;
            service=OwnedFixtureService.CreateOwned(run,store,brokerSid,clientSid,deniedSid,fixtureHash);
            service.VerifyProvisioned();
            step="fixed-exchange";
            exchange=FixtureLiveExchange.RunController(bridge,service,account,control,run,store,brokerSid,clientSid,fixtureHash,
                parent.Pid,parent.Birth,requireFresh,ref positive,ref positiveMayExist);
            Check(exchange!=null&&positive!=null&&positive.ExitVerified&&!positiveMayExist&&bridge.ProtocolComplete
                &&account.ProcessCleanupVerified&&exchange.Store!=null&&exchange.Store.Length==3,"fixed native exchange incomplete");
            positivePid=exchange.PositivePid;positiveBirth=exchange.PositiveBirth;
            brokerPid=service.PinnedPid;brokerBirth=service.PinnedBirth;
            deniedPid=account.Pid;deniedBirth=account.Birth;
            Check(brokerPid!=0&&brokerBirth!=0&&deniedPid!=0&&deniedBirth!=0,"retained service/denied pins missing");
            fixtureVerified=true;
            // Last bridge disconnect was observed by the controller; positive
            // child and normal parent's staged image/handoff leases are released.
            bridge.Dispose();positive.Dispose();positive=null;
            step="service-stop-delete";serviceCleanupAttempted=true;service.StopAndDeleteOwned();serviceAbsent=true;service.Dispose();service=null;
            step="service-cleanup-receipt";
            FixtureNativeReceipts.Cleanup(control.ReadReceiptWhenReady("service-cleanup.json",5000),run);
            step="account-remove";account.CleanupOwnedProcess();Check(account.ProcessCleanupVerified,"denied process cleanup incomplete");
            accountRemovalAttempted=true;account.RemoveVerifiedAccount();Check(account.AccountRemoved,"denied account absence not verified");accountAbsent=true;account.Dispose();account=null;
            // Do not remove any original evidence after a resource/identity
            // failure. These exact archives are separate from mere cleanup.
            step="service-archive";requireFresh();
            archive=ServiceEvidenceArchiveDraft.ArchiveCompleteAndRemove(control,run,store,brokerSid,clientSid,deniedSid,
                brokerPid,brokerBirth,positivePid,positiveBirth,deniedPid,deniedBirth,fixtureHash,exchange.Before,exchange.Denied,exchange.After,exchange.Store,manifestHash,parent,controller);
            serviceArchive=archive.PathName;
            Check(!String.IsNullOrEmpty(serviceArchive),"service archive absent");serviceArchiveComplete=true;
            control.Dispose();control=null;
            step="account-journal-archive";requireFresh();
            accountEvidence=recovery.ArchiveCompleteAndCleanup(deniedSid,controller.Pid,controller.Birth,deniedPid,deniedBirth);
            accountArchive=accountEvidence.PathName;
            Check(!String.IsNullOrEmpty(accountArchive)&&recovery.SourceRemoved,"account journal archive/source cleanup incomplete");
            accountArchiveComplete=true;recovery.Dispose();recovery=null;
            step="stage-remove";requireFresh();
            Check(serviceAbsent&&accountAbsent&&serviceArchiveComplete&&accountArchiveComplete&&!positiveMayExist,"stage cleanup prerequisites missing");
            stage.Cleanup();stageRemoved=true;stage.Dispose();stage=null;
        }catch(Exception error){
            Failed(failures,step,error);
        }finally{
            // Failure reconciliation is not another inference/provisioning
            // attempt; do not use a resource HOLD to skip owned cleanup.
            // Close transport first so normal parent unwinds its owned Job.
            Attempt(failures,"bridge-close",delegate{bridge.Dispose();});
            if(positive!=null){
                if(positiveMayExist){
                    Attempt(failures,"positive-abort-exit",delegate{
                        positive.VerifyAbortExitAfterClosingBridge(bridge);
                        Check(positive.AbortExitVerified,"positive abort exit uncertain");
                        positiveAbort=true;positiveMayExist=false;
                    });
                }
                Attempt(failures,"positive-handle-close",delegate{positive.Dispose();});positive=null;
            }
            if(positiveMayExist)failures.Add("positive-launch-unresolved");
            if(account!=null){
                Attempt(failures,"denied-process-cleanup",delegate{
                    account.CleanupOwnedProcess();Check(account.ProcessCleanupVerified,"denied process exit uncertain");
                    deniedPid=account.Pid;deniedBirth=account.Birth;
                });
            }
            if(service!=null){
                if(!serviceAbsent&&!serviceCleanupAttempted){
                    serviceCleanupAttempted=true;
                    Attempt(failures,"owned-service-reconcile",delegate{service.StopAndDeleteOwned();serviceAbsent=true;});
                }
                Attempt(failures,"service-handle-close",delegate{service.Dispose();});service=null;
            }
            if(serviceAttempted&&!serviceAbsent)failures.Add("service-absence-unresolved");
            if(account!=null){
                // If service creation may have occurred without a retained
                // handle, or a positive child may still be live, preserve the
                // exact standard account/journal rather than guess identity.
                if(!accountAbsent&&!accountRemovalAttempted&&account.ProcessCleanupVerified&&(!serviceAttempted||serviceAbsent)&&!positiveMayExist){
                    accountRemovalAttempted=true;
                    Attempt(failures,"owned-account-remove",delegate{
                        account.RemoveVerifiedAccount();Check(account.AccountRemoved,"account absence uncertain");accountAbsent=true;
                    });
                }
                Attempt(failures,"account-handle-close",delegate{account.Dispose();});account=null;
            }
            if(accountAttempted&&!accountAbsent)failures.Add("account-absence-unresolved");
            // Partial or failed archive/stage evidence is deliberately left at
            // the exact run-scoped protected paths. No recursive cleanup, no
            // source deletion after failed verification or guessed identities.
            if(control!=null){Attempt(failures,"control-handle-close",delegate{control.Dispose();});control=null;}
            if(stage!=null){Attempt(failures,"stage-handle-close",delegate{stage.Dispose();});stage=null;}
            if(recovery!=null){Attempt(failures,"recovery-handle-close",delegate{recovery.Dispose();});recovery=null;}
            if(watchdog!=null){
                Attempt(failures,"watchdog-stop",delegate{resources=watchdog.StopAndReport();});
                Attempt(failures,"watchdog-close",delegate{watchdog.Dispose();});watchdog=null;
            }
            if(optedIn)Attempt(failures,"opt-in-restore",delegate{Environment.SetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE",previousOptIn);});
        }
        bool cleanupVerified=stageRemoved&&serviceAbsent&&accountAbsent&&serviceArchiveComplete&&accountArchiveComplete&&!positiveMayExist;
        if(fixtureVerified&&cleanupVerified&&failures.Count==0&&resources!=null&&resources.ObservationOK&&resources.WatchdogExited){
            Attempt(failures,"final-evidence-seal",delegate{Check(archive!=null,"archive missing");archive.Seal(resources,accountEvidence);});
        }
        return new Report(run,store,serviceArchive,accountArchive,journalIdentity,failures,resources,exchange==null?null:exchange.Store,fixtureVerified,cleanupVerified,
            stageAttempted,serviceAttempted,serviceAbsent,accountAbsent,positiveMayExist,positiveAbort,
            brokerPid,brokerBirth,deniedPid,deniedBirth,positivePid,positiveBirth);
    }
}
