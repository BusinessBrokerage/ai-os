// Source-only durable startup ownership. Native callers must separately stage
// the exact journal directory (BA/SY full; BU read) and retain parent leases.
// A partial record or missing cleanup stays HOLD; no automatic deletion/retry.
#pragma once
namespace startup_native {
class startup_ownership {
    fixed_scope scope;identity shim,parent,child;pin root;std::vector<pin> records;std::vector<wstring> hashes;bool attempted=false,child_pinned=false;
    static wstring text(const identity& p){return std::to_wstring(p.pid)+L" "+std::to_wstring(p.birth)+L" "+std::to_wstring(p.session)+L" "+p.user;}
    std::wstring prefix()const{return L"run "+scope.run+L"\nmanifest_sha256 "+scope.manifest_sha+L"\nshim "+text(shim)+L"\nparent "+text(parent)+L"\n";}
    void append(const wchar_t* name,const wstring &content){
        root.verify();std::set<wstring> names;for(const auto &p:records)names.insert(p.path.substr(root.path.size()+1));exact_inventory(root.path,names);wstring path=root.path+L"\\"+name;
        PSECURITY_DESCRIPTOR sd=nullptr;req(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x1200a9;;;BU)",SDDL_REVISION_1,&sd,nullptr));local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        std::string bytes;for(wchar_t c:content){req(c==10||(c>=32&&c<=126));bytes.push_back(static_cast<char>(c));}req(!bytes.empty()&&bytes.size()<=4096);
        handle created(CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE|READ_CONTROL,0,&sa,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH,nullptr));auto id=inspect(created.h,false);acl(created.h,true,false);DWORD n=0;req(WriteFile(created.h,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr)&&n==bytes.size()&&FlushFileBuffers(created.h));wstring hash=digest(created.h,4096);std::array<char,4096> readback{};req(ReadFile(created.h,readback.data(),static_cast<DWORD>(readback.size()),&n,nullptr)&&n==bytes.size()&&std::string(readback.data(),n)==bytes);created.close();
        records.emplace_back(path,false,true,false);req(same_id(records.back().identity,id)&&digest(records.back().lease.h,4096)==hash);hashes.push_back(hash);names.insert(name);exact_inventory(root.path,names);root.verify();
    }
public:
    startup_ownership(const fixed_scope& s,const identity& controller,const identity& normal):scope(s),shim(controller),parent(normal),root(s.drive+L"\\ProgramData\\AIOSGovernorStartupJournal-"+s.run,true,true,false){req(s.valid()&&role(shim,s.bootstrap(),s.bootstrap_sha,true)&&role(parent,s.controller(),s.controller_sha,false));exact_inventory(root.path,{});}
    void record_intent(){req(!attempted&&records.empty());attempted=true;append(L"create-intent.txt",L"AIOS_W3B_STARTUP_INTENT_V1\n"+prefix()+L"child_creation suspended_atomic_job\ndecision HOLD\n");}
    void record_child(const identity& p,HANDLE process,HANDLE job){
        req(attempted&&!child_pinned&&records.size()==1&&role(p,scope.controller(),scope.controller_sha,true)&&p.parent_pid==shim.pid&&p.user==shim.user&&p.session==shim.session);
        exact_role_process(process,p);exact_child_parent(process,p,shim);BOOL in_job=FALSE;req(IsProcessInJob(process,job,&in_job)&&in_job);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};DWORD returned=0;req(QueryInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits),&returned)&&limits.BasicLimitInformation.LimitFlags==(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS)&&limits.BasicLimitInformation.ActiveProcessLimit==4);
        child=p;append(L"child-pin.txt",L"AIOS_W3B_STARTUP_CHILD_PIN_V1\n"+prefix()+L"intent_sha256 "+hashes[0]+L"\nchild "+text(child)+L"\nimage_sha256 "+child.sha+L"\njob_limits kill_on_close active_processes_4\ndecision HOLD\n");child_pinned=true;
    }
    std::string verify_child(const identity& expected,HANDLE process,HANDLE job)const{
        req(child_pinned&&exact(child,expected)&&records.size()==2&&hashes.size()==2);root.verify();exact_inventory(root.path,{L"create-intent.txt",L"child-pin.txt"});for(size_t i=0;i<records.size();++i){records[i].verify();req(digest(records[i].lease.h,4096)==hashes[i]);}exact_role_process(process,child);BOOL in_job=FALSE;req(IsProcessInJob(process,job,&in_job)&&in_job);std::string value;for(wchar_t c:hashes[1]){req((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f'));value.push_back(static_cast<char>(c));}return value;
    }
};
}
