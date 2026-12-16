// One disposable AppContainer per command. Build with the x64 MinGW toolchain.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <userenv.h>
#include <aclapi.h>
#include <sddl.h>
#include <objbase.h>
#include <string>
#include <vector>
#include <cstdio>
#include <stdexcept>
#include <memory>
#include <utility>
using std::wstring;
using std::vector;

struct Failure { const char* stage; DWORD code; };
void check(BOOL ok, const char* stage) { if (!ok) throw Failure{stage,GetLastError()}; }
void status(DWORD rc, const char* stage) { if (rc) throw Failure{stage,rc}; }
struct Handle {
    HANDLE h = nullptr;
    ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle() = default;
    Handle(const Handle&) = delete;
    void reset(HANDLE v) { if (h) CloseHandle(h); h=v; }
};
struct Local {
    void* ptr = nullptr;
    ~Local() { if (ptr) LocalFree(ptr); }
};
struct Container {
    wstring name;
    PSID sid = nullptr;
    Container() {
        GUID id{};
        status(CoCreateGuid(&id),"guid");
        wchar_t buf[42];
        StringFromGUID2(id,buf,42);
        name=L"DSH.Sandbox."+wstring(buf+1,36);
        status(CreateAppContainerProfile(name.c_str(),name.c_str(),L"DSH command",nullptr,0,&sid),"create profile");
    }
    ~Container() {
        if (sid) FreeSid(sid);
        HRESULT rc=DeleteAppContainerProfile(name.c_str());
        if (FAILED(rc)) fwprintf(stderr,L"custom-sandbox: profile cleanup %ls: 0x%lx\n",name.c_str(),(unsigned long)rc);
    }
};

// Operate on an open handle, never reopen by name during teardown. Remove only
// this invocation's explicit ACEs, preserving concurrent edits by other users.
struct Grant {
    Handle file;
    PSID sid;
    bool installed=false;
    explicit Grant(PSID who): sid(who) {}
    void change(const wstring& p, const wstring& access) {
        if (p.size()<4 || p[1]!=L':' || p[2]!=L'\\' || p.find(L':',2)!=wstring::npos) throw Failure{"unsafe root",ERROR_INVALID_NAME};
        const DWORD flags=FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        file.h=CreateFileW(p.c_str(),READ_CONTROL|WRITE_DAC|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,flags,nullptr);
        check(file.h!=INVALID_HANDLE_VALUE,"open grant");
        BY_HANDLE_FILE_INFORMATION info{};
        check(GetFileInformationByHandle(file.h,&info),"grant stat");
        bool folder=info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || (!folder && info.nNumberOfLinks>1)) throw Failure{"ambiguous grant",ERROR_ACCESS_DENIED};
        const bool self=access==L"write-self" || access==L"read-self";
        EXPLICIT_ACCESSW entry[1]{};
        for (auto& e:entry) {
            e.grfInheritance=folder ? SUB_CONTAINERS_AND_OBJECTS_INHERIT : NO_INHERITANCE;
            e.Trustee.TrusteeForm=TRUSTEE_IS_SID;
            e.Trustee.TrusteeType=TRUSTEE_IS_UNKNOWN;
            e.Trustee.ptstrName=(LPWSTR)sid;
        }
        const int count=1;
        entry[0].grfAccessMode=GRANT_ACCESS;
        entry[0].grfAccessPermissions=FILE_GENERIC_READ|FILE_GENERIC_EXECUTE;
        if (access==L"write" || access==L"write-self") entry[0].grfAccessPermissions|=FILE_GENERIC_WRITE|(folder ? 0 : DELETE);
        else if (access!=L"read" && access!=L"read-self") throw Failure{"invalid grant",ERROR_INVALID_PARAMETER};
        PACL existing=nullptr, updated=nullptr;
        Local sd, next;
        status(GetSecurityInfo(file.h,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&existing,nullptr,&sd.ptr),"read ACL");
        if (!existing) throw Failure{"null ACL",ERROR_INVALID_ACL};
        status(SetEntriesInAclW(count,entry,existing,&updated),"compose ACL");
        next.ptr=updated;
        if (self) {
            // Do not propagate this grant into existing children. New files inherit
            // it at creation. Remove these grants before the subtree grants.
            SECURITY_DESCRIPTOR desc{};
            check(InitializeSecurityDescriptor(&desc,SECURITY_DESCRIPTOR_REVISION),"init descriptor");
            check(SetSecurityDescriptorDacl(&desc,TRUE,updated,FALSE),"compose descriptor");
            check(SetKernelObjectSecurity(file.h,DACL_SECURITY_INFORMATION,&desc),"apply shallow ACL");
        } else {
            status(SetSecurityInfo(file.h,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,updated,nullptr),"apply ACL");
        }
        installed=true;
    }
    DWORD revoke() {
        if (!installed) return 0;
        PACL acl=nullptr;
        Local sd;
        DWORD rc=GetSecurityInfo(file.h,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&acl,nullptr,&sd.ptr);
        if (rc || !acl) return rc ? rc : ERROR_INVALID_ACL;
        for (int i=acl->AceCount-1;i>=0;--i) {
            void* raw=nullptr;
            if (!GetAce(acl,i,&raw)) return GetLastError();
            auto ace=(ACCESS_ALLOWED_ACE*)raw;
            if (!(ace->Header.AceFlags & INHERITED_ACE) &&
                (ace->Header.AceType==ACCESS_DENIED_ACE_TYPE || ace->Header.AceType==ACCESS_ALLOWED_ACE_TYPE) &&
                EqualSid(&ace->SidStart,sid) && !DeleteAce(acl,i)) return GetLastError();
        }
        rc=SetSecurityInfo(file.h,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,acl,nullptr);
        if (!rc) installed=false;
        return rc;
    }
    ~Grant() { DWORD rc=revoke(); if (rc) fwprintf(stderr,L"custom-sandbox: grant cleanup error %lu\n",rc); }
};

wstring quote(const wstring& s) {
    wstring out=L"\"";
    size_t backslashes=0;
    for (auto ch:s) {
        if (ch==L'\\') { ++backslashes;continue; }
        out.append(ch==L'"' ? 2*backslashes+1 : backslashes,L'\\');
        backslashes=0;
        out+=ch;
    }
    out.append(2*backslashes,L'\\');
    return out+L"\"";
}
struct Attributes {
    vector<BYTE> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list=nullptr;
    Attributes() {
        SIZE_T n=0;
        InitializeProcThreadAttributeList(nullptr,2,0,&n);
        storage.resize(n);
        list=(LPPROC_THREAD_ATTRIBUTE_LIST)storage.data();
        check(InitializeProcThreadAttributeList(list,2,0,&n),"attributes");
    }
    ~Attributes(){ DeleteProcThreadAttributeList(list); }
};
// PowerShell 5 writes localized startup diagnostics before -Command can set
// UTF-8. Hold just the first line until the bootstrap confirms cwd recovery.
// After the boundary, relay bytes verbatim, including identical user errors.
struct ShellErrors {
    Handle reader,writer,thread;
    DWORD error=0;
    void send(const char* data, size_t size) {
        while (size && !error) {
            DWORD sent=0;
            if (!WriteFile(GetStdHandle(STD_ERROR_HANDLE),data,(DWORD)size,&sent,nullptr) || !sent) {
                error=ERROR_WRITE_FAULT;
                break;
            }
            data+=sent; size-=sent;
        }
    }
    void relay() {
        std::string first,line;
        bool startup=true;
        char buf[8192]; DWORD n;
        while (ReadFile(reader.h,buf,sizeof(buf),&n,nullptr)) {
            DWORD i=0;
            while (startup && i<n) {
                char c=buf[i++];
                line+=c;
                if (line.size()>4096) {
                    send(first.data(),first.size()); first.clear();
                    send(line.data(),line.size()); line.clear(); startup=false;
                } else if (c=='\n') {
                    bool recovered=line=="DSH:cwd-restored\r\n";
                    if (recovered || line=="DSH:cwd-ready\r\n") {
                        if (!recovered) send(first.data(),first.size());
                        first.clear(); startup=false;
                    } else if (first.empty() && line.find("FileSystem")!=std::string::npos &&
                               line.find("InitializeDefaultDrives")!=std::string::npos) first=line;
                    else {
                        send(first.data(),first.size()); first.clear();
                        send(line.data(),line.size());
                    }
                    line.clear();
                }
            }
            send(buf+i,n-i);
        }
        if (GetLastError()!=ERROR_BROKEN_PIPE) error=GetLastError();
        send(first.data(),first.size()); send(line.data(),line.size());
    }
    static DWORD WINAPI pump(void* data) {
        auto self=static_cast<ShellErrors*>(data);
        try { self->relay(); } catch (...) { self->error=ERROR_NOT_ENOUGH_MEMORY; }
        self->reader.reset(nullptr);
        return 0;
    }
    void start() {
        check(CreatePipe(&reader.h,&writer.h,nullptr,0),"startup pipe");
        thread.h=CreateThread(nullptr,0,pump,this,0,nullptr);
        check(thread.h!=nullptr,"startup relay");
    }
    void finish() {
        writer.reset(nullptr);
        if (thread.h) WaitForSingleObject(thread.h,INFINITE);
        thread.reset(nullptr);
    }
    ~ShellErrors(){ finish(); }
};
DWORD launch(PSID sid, bool network, bool shell, wchar_t** args) {
    SECURITY_CAPABILITIES caps{};
    caps.AppContainerSid=sid;
    BYTE sids[3][SECURITY_MAX_SID_SIZE];
    SID_AND_ATTRIBUTES rights[3]{};
    if (network) {
        const WELL_KNOWN_SID_TYPE types[]={WinCapabilityInternetClientSid,WinCapabilityInternetClientServerSid,WinCapabilityPrivateNetworkClientServerSid};
        for (int i=0;i<3;++i) {
            DWORD size=sizeof(sids[i]);
            check(CreateWellKnownSid(types[i],nullptr,sids[i],&size),"capability");
            rights[i]={sids[i],SE_GROUP_ENABLED};
        }
        caps.Capabilities=rights; caps.CapabilityCount=3;
    }
    Attributes attrs;
    check(UpdateProcThreadAttribute(attrs.list,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),nullptr,nullptr),"security capabilities");
    STARTUPINFOEXW si{};
    si.StartupInfo.cb=sizeof(si);
    si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    si.lpAttributeList=attrs.list;
    ShellErrors errors;
    if (shell) errors.start();
    Handle pipes[3]; HANDLE inherit[3];
    DWORD ids[]={STD_INPUT_HANDLE,STD_OUTPUT_HANDLE,STD_ERROR_HANDLE};
    for (int i=0;i<3;++i) {
        HANDLE src=shell && i==2 ? errors.writer.h : GetStdHandle(ids[i]);
        check(DuplicateHandle(GetCurrentProcess(),src,GetCurrentProcess(),&pipes[i].h,0,TRUE,DUPLICATE_SAME_ACCESS),"duplicate stdio");
        inherit[i]=pipes[i].h;
    }
    si.StartupInfo.hStdInput=inherit[0]; si.StartupInfo.hStdOutput=inherit[1]; si.StartupInfo.hStdError=inherit[2];
    check(UpdateProcThreadAttribute(attrs.list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),nullptr,nullptr),"stdio list");
    Handle job;
    job.h=CreateJobObjectW(nullptr,nullptr);
    check(job.h!=nullptr,"job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    check(SetInformationJobObject(job.h,JobObjectExtendedLimitInformation,&limits,sizeof(limits)),"job limits");
    wstring cmd;
    for (int i=0;args[i];++i) { if (i) cmd+=L" "; cmd+=quote(args[i]); }
    PROCESS_INFORMATION pi{};
    check(CreateProcessW(nullptr,cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT,nullptr,nullptr,&si.StartupInfo,&pi),"create process");
    Handle child,thread,token;
    child.h=pi.hProcess; thread.h=pi.hThread;
    try {
        check(AssignProcessToJobObject(job.h,child.h),"assign job");
        check(OpenProcessToken(child.h,TOKEN_QUERY,&token.h),"token");
        DWORD value=0,len=0;
        check(GetTokenInformation(token.h,TokenIsAppContainer,&value,sizeof(value),&len),"verify token");
        if (value!=1) throw Failure{"unconfined token",ERROR_ACCESS_DENIED};
        check(ResumeThread(thread.h)!=DWORD(-1),"resume");
    } catch (...) { TerminateProcess(child.h,1); throw; }
    check(WaitForSingleObject(child.h,INFINITE)==WAIT_OBJECT_0,"wait");
    DWORD exitCode;
    check(GetExitCodeProcess(child.h,&exitCode),"exit code");
    if (shell) {
        job.reset(nullptr);
        pipes[2].reset(nullptr);
        errors.finish();
        status(errors.error,"stderr relay");
    }
    return exitCode;
}
int wmain(int argc,wchar_t** argv) {
    try {
        if (argc<4 || (wstring(argv[1])!=L"offline" && wstring(argv[1])!=L"default")) throw Failure{"usage",87};
        // Serialize cooperating runners while mixed-tree grants are live.
        Handle mutex;
        mutex.h=CreateMutexW(nullptr,FALSE,L"Local\\DSH.CustomSandbox.TransientGrants.v1");
        check(mutex.h!=nullptr,"grant mutex");
        DWORD wait=WaitForSingleObject(mutex.h,60000);
        if (wait!=WAIT_OBJECT_0 && wait!=WAIT_ABANDONED) throw Failure{"grant busy",ERROR_BUSY};
        struct Unlock { HANDLE h; ~Unlock(){ ReleaseMutex(h); } } unlock{mutex.h};
        Container container;
        vector<std::unique_ptr<Grant>> grants;
        int i=2;
        for (;i+1<argc && wstring(argv[i])!=L"--" && wstring(argv[i])!=L"--powershell";i+=2) {
            auto grant=std::make_unique<Grant>(container.sid);
            grant->change(argv[i+1],argv[i]);
            grants.push_back(std::move(grant));
        }
        if (i+1>=argc) throw Failure{"missing command",87};
        bool shell=wstring(argv[i])==L"--powershell";
        if (!shell && wstring(argv[i])!=L"--") throw Failure{"missing command",87};
        DWORD result=launch(container.sid,wstring(argv[1])==L"default",shell,argv+i+1);
        while (!grants.empty()) { status(grants.back()->revoke(),"cleanup"); grants.pop_back(); }
        return result;
    } catch (const Failure& e) { fprintf(stderr,"custom-sandbox: %s (Windows %lu)\n",e.stage,e.code); return 125; }
      catch (...) { fprintf(stderr,"custom-sandbox: unexpected failure\n"); return 125; }
}
