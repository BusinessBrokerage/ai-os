// Fixed inner exchange choreography. No Main or UAC, account creation, SCM
// provisioning, resource admission or cleanup authority. The outer controller
// must authenticate the bridge and own/reconcile every provisioned resource.
using System;

internal static class FixtureLiveExchange {
    internal sealed class Result {
        public readonly string Before,Denied,After;
        public readonly WindowsServiceStoreObserver.Observation[] Store;
        public readonly uint PositivePid; public readonly ulong PositiveBirth;
        internal Result(string before,string denied,string after,
            WindowsServiceStoreObserver.Observation[] store,uint pid,ulong birth){
            Before=before;Denied=denied;After=after;Store=store;PositivePid=pid;PositiveBirth=birth;
        }
        // This is a fixed fixture receipt, not permission to dispatch jobs.
        public bool AuthorizesDispatch {get{return false;}}
    }
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static void VerifyBroker(OwnedFixtureService service,uint pid,ulong birth){
        Check(service.PinnedPid==pid&&service.PinnedBirth==birth,"retained SCM identity changed");
    }
    // Parent has already authenticated READY/HELLO and retains authoritative
    // UAC process handle; its independently reviewed fixture hash is required.
    public static void RunParent(FixtureElevationBridge bridge,string run,string fixtureHash){
        bridge.ParentWaitPositiveRequest();
        using(OwnedPositiveParent child=OwnedPositiveParent.StartPinned(run,fixtureHash)){
            uint pid=child.PinnedPid,brokerPid=child.HandoffBrokerPid;
            ulong birth=child.PinnedBirth,brokerBirth=child.HandoffBrokerBirth;
            bridge.ParentPositiveStarted(pid,birth);
            bridge.ParentWaitBefore();
            bridge.ParentBeforeReceipt(child.ReadNextPhase(),brokerPid,brokerBirth);
            bridge.ParentWaitAfter();
            bridge.ParentAfterReceipt(child.ReadNextPhase(),brokerPid,brokerBirth);
            bridge.ParentWaitAck();
            child.FinishAfterControllerAck();
            bridge.ParentExited();
            bridge.ParentWaitComplete();
            Check(bridge.ProtocolComplete,"parent transport incomplete");
        }
        // Outer normal parent disposes bridge then waits for exact UAC child.
        // On any failure the using block closes the owned Job before unwind;
        // controller must close its transport and independently observe exit.
    }
    // Caller has authenticated READY/HELLO, established resource admission,
    // created one owned journal/account/stage/control/service, and owns cleanup
    // even on every exception. Guard must remeasure independent host telemetry
    // (missing/stale => throw); never use caller-supplied metrics as authority.
    public static Result RunController(FixtureElevationBridge bridge,OwnedFixtureService service,
        DisposableDeniedAccount account,AiosGovernorServiceControl control,
        string run,string storeId,string brokerSid,string clientSid,string fixtureHash,
        uint parentPid,ulong parentBirth,Action requireFreshResources,
        ref ObservedPositiveChild retainedChild,ref bool positiveLaunchMayExist){
        Check(requireFreshResources!=null,"resource guard required");
        Check(retainedChild==null&&!positiveLaunchMayExist,"positive lifetime state already in use");
        requireFreshResources();
        service.StartAndPin();
        uint brokerPid=service.PinnedPid;ulong brokerBirth=service.PinnedBirth;
        FixtureNativeReceipts.Ready(control.ReadReceiptWhenReady("service-ready.json",10000),run,storeId,brokerSid,brokerPid,brokerBirth);
        IntPtr[] refs=FixtureNativeReceipts.StoreReferences(control.ReadReceiptWhenReady("service-store.json",10000),run);
        var store=service.InspectStore(run,refs[0],refs[1],refs[2]);
        Check(store!=null&&store.Length==3,"native store observations absent");
        requireFreshResources();VerifyBroker(service,brokerPid,brokerBirth);
        account.LaunchDenied(fixtureHash); // suspended + exact job, no GO yet
        uint deniedPid=account.Pid;ulong deniedBirth=account.Birth;string deniedSid=account.Sid;
        Check(deniedPid!=brokerPid&&deniedPid!=parentPid&&deniedBirth!=0&&deniedSid!=clientSid,"denied process pin conflicts");
        control.WritePositiveHandoff(brokerPid,brokerBirth,fixtureHash);
        // The fixed request can reach the normal parent even if a subsequent
        // transport check fails. Until exact independent exit evidence exists,
        // a null observer is unresolved, not proof no positive child launched.
        positiveLaunchMayExist=true;
        bridge.ControllerPositiveRequest();
        var candidate=bridge.ControllerWaitPositive();
        Check(candidate.Pid!=brokerPid&&candidate.Pid!=deniedPid,"positive process pin conflicts");
        // Transfer the independently verified live handle immediately to the
        // outer controller. It must survive any exception until abort exit is
        // verified; do not dispose this observer in the inner exchange.
        retainedChild=ObservedPositiveChild.OpenPinned(run,parentPid,parentBirth,clientSid,candidate.Pid,candidate.Birth,fixtureHash);
        ObservedPositiveChild child=retainedChild;
        {
            requireFreshResources();VerifyBroker(service,brokerPid,brokerBirth);child.VerifyLive();
            control.WritePin("before",candidate.Pid,candidate.Birth);
            control.Signal("before");bridge.ControllerBefore();
            string before=bridge.ControllerBeforeReceipt(brokerPid,brokerBirth);
            FixtureNativeReceipts.Exchange(control.ReadReceiptWhenReady("service-before.json",5000),run,"before",clientSid,candidate.Pid,candidate.Birth);
            child.MarkVerifiedPhase("before");VerifyBroker(service,brokerPid,brokerBirth);
            requireFreshResources();child.VerifyLive();
            account.Resume();control.Signal("denied");
            string denied=account.ReadReceipt(8000);
            FixtureNativeReceipts.Denied(denied,run,deniedSid,deniedPid,deniedBirth);
            account.CleanupOwnedProcess();
            requireFreshResources();VerifyBroker(service,brokerPid,brokerBirth);child.VerifyLive();
            control.WritePin("after",candidate.Pid,candidate.Birth);
            control.Signal("after");bridge.ControllerAfter();
            string after=bridge.ControllerAfterReceipt(brokerPid,brokerBirth);
            FixtureNativeReceipts.Exchange(control.ReadReceiptWhenReady("service-after.json",5000),run,"after",clientSid,candidate.Pid,candidate.Birth);
            child.MarkVerifiedPhase("after");VerifyBroker(service,brokerPid,brokerBirth);
            Check(FixtureElevationBridge.ValidateReceiptPair(run,clientSid,candidate.Pid,candidate.Birth,brokerPid,brokerBirth,before,after),"positive transcript does not match independent pins");
            FixtureNativeReceipts.ExchangesComplete(control.ReadReceiptWhenReady("service-exchanges-complete.json",5000),run);
            requireFreshResources();child.BeforeControllerAck();
            control.Signal("ack");bridge.ControllerAck();
            child.VerifyExitAfterAck();positiveLaunchMayExist=false;bridge.ControllerWaitExited();
            Check(child.ExitVerified,"positive exit not independently verified");
            bridge.ControllerComplete();bridge.ControllerWaitDisconnect();
            Check(bridge.ProtocolComplete,"controller transport incomplete");
            // Caller must still prove SCM/service/pipe/store absence, archive
            // and remove only exact evidence/account/stage objects.
            return new Result(before,denied,after,store,candidate.Pid,candidate.Birth);
        }
    }
}
