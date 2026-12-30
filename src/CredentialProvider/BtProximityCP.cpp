// BtProximityCP.cpp
// V2 Credential Provider implementation for BtProximity.
// Always falls back safely to manual password logon if service/IPC/credential is unavailable.

#include "BtProximityCP.h"
#include "IpcClient.h"
#include <ntsecapi.h>
#include <objidl.h>
#include <shlwapi.h>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <new>
#include <string>
#include <vector>

namespace
{
    std::atomic<LONG> g_dllRefCount{ 0 };
    std::atomic<HINSTANCE> g_moduleInst{ nullptr };

    HRESULT DupStringCoTask(const wchar_t* src, LPWSTR* dst) noexcept
    {
        if (!dst) return E_POINTER;
        *dst = nullptr;
        if (!src) return E_INVALIDARG;
        return SHStrDupW(src, dst);
    }

    bool RegisterInGit(IUnknown* punk, REFIID riid, DWORD* pCookie) noexcept
    {
        if (!punk || !pCookie) return false;
        *pCookie = 0;
        IGlobalInterfaceTable* git = nullptr;
        HRESULT hr = CoCreateInstance(
            CLSID_StdGlobalInterfaceTable,
            nullptr,
            CLSCTX_INPROC_SERVER,
            IID_IGlobalInterfaceTable,
            reinterpret_cast<void**>(&git));
        if (FAILED(hr) || !git) return false;
        hr = git->RegisterInterfaceInGlobal(punk, riid, pCookie);
        git->Release();
        if (FAILED(hr))
        {
            *pCookie = 0;
            return false;
        }
        return true;
    }

    void RevokeFromGit(DWORD cookie) noexcept
    {
        if (cookie == 0) return;
        IGlobalInterfaceTable* git = nullptr;
        HRESULT hr = CoCreateInstance(
            CLSID_StdGlobalInterfaceTable,
            nullptr,
            CLSCTX_INPROC_SERVER,
            IID_IGlobalInterfaceTable,
            reinterpret_cast<void**>(&git));
        if (SUCCEEDED(hr) && git)
        {
            git->RevokeInterfaceFromGlobal(cookie);
            git->Release();
        }
    }

    template <typename T>
    T* GetFromGit(DWORD cookie, REFIID riid) noexcept
    {
        if (cookie == 0) return nullptr;
        IGlobalInterfaceTable* git = nullptr;
        HRESULT hr = CoCreateInstance(
            CLSID_StdGlobalInterfaceTable,
            nullptr,
            CLSCTX_INPROC_SERVER,
            IID_IGlobalInterfaceTable,
            reinterpret_cast<void**>(&git));
        if (FAILED(hr) || !git) return nullptr;
        T* out = nullptr;
        hr = git->GetInterfaceFromGlobal(cookie, riid, reinterpret_cast<void**>(&out));
        git->Release();
        return SUCCEEDED(hr) ? out : nullptr;
    }

    template <typename T>
    void ReleaseEventRef(DWORD cookie, T* rawFallback) noexcept
    {
        if (cookie != 0) RevokeFromGit(cookie);
        if (rawFallback) rawFallback->Release();
    }

    bool IsSupportedUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus) noexcept
    {
        return cpus == CPUS_UNLOCK_WORKSTATION || cpus == CPUS_LOGON;
    }

    // Packs KERB_INTERACTIVE_UNLOCK_LOGON (CPUS_UNLOCK_WORKSTATION) or
    // KERB_INTERACTIVE_LOGON (CPUS_LOGON) into a single CoTaskMemAlloc buffer.
    // Caller must clear UnlockCredential immediately afterward.
    HRESULT PackKerbUnlockLogon(
        const BtProximity::CP::UnlockCredential& cred,
        CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
        BYTE** ppBuf,
        DWORD* pcbBuf) noexcept
    {
        if (!ppBuf || !pcbBuf) return E_POINTER;
        *ppBuf = nullptr;
        *pcbBuf = 0;

        if (!IsSupportedUsageScenario(cpus)) return E_INVALIDARG;

        const size_t dBytes = cred.domain.size() * sizeof(wchar_t);
        const size_t uBytes = cred.username.size() * sizeof(wchar_t);
        const size_t pBytes = cred.password.size() * sizeof(wchar_t);
        if (dBytes > 65534 || uBytes > 65534 || pBytes > 65534) return E_INVALIDARG;

        const bool isUnlock = (cpus == CPUS_UNLOCK_WORKSTATION);
        const size_t headerSize = isUnlock ? sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) : sizeof(KERB_INTERACTIVE_LOGON);
        const size_t total = headerSize + dBytes + uBytes + pBytes;
        BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(total));
        if (!buf) return E_OUTOFMEMORY;
        ZeroMemory(buf, total);

        KERB_INTERACTIVE_LOGON* logon = isUnlock
            ? &reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(buf)->Logon
            : reinterpret_cast<KERB_INTERACTIVE_LOGON*>(buf);
        logon->MessageType = isUnlock ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;

        BYTE* cursor = buf + headerSize;
        auto WriteStr = [&](UNICODE_STRING& us, const std::wstring& s, size_t nBytes) {
            us.Length = static_cast<USHORT>(nBytes);
            us.MaximumLength = static_cast<USHORT>(nBytes);
            if (nBytes > 0)
            {
                std::memcpy(cursor, s.data(), nBytes);
                us.Buffer = reinterpret_cast<PWSTR>(cursor - buf); // Relative offset for serialization!
                cursor += nBytes;
            }
            else
            {
                us.Buffer = nullptr;
            }
        };

        WriteStr(logon->LogonDomainName, cred.domain, dBytes);
        WriteStr(logon->UserName, cred.username, uBytes);
        WriteStr(logon->Password, cred.password, pBytes);

        *ppBuf = buf;
        *pcbBuf = static_cast<DWORD>(total);
        return S_OK;
    }

    HRESULT LookupNegotiatePackage(ULONG* pAuthPkg) noexcept
    {
        if (!pAuthPkg) return E_POINTER;
        *pAuthPkg = 0;

        HANDLE hLsa = nullptr;
        NTSTATUS st = LsaConnectUntrusted(&hLsa);
        if (st < 0 || !hLsa) return HRESULT_FROM_NT(st);

        LSA_STRING name{};
        static constexpr char kPkg[] = "Negotiate"; // NEGOSSP_NAME_A
        name.Buffer = const_cast<PCHAR>(kPkg);
        name.Length = static_cast<USHORT>(sizeof(kPkg) - 1);
        name.MaximumLength = name.Length;

        st = LsaLookupAuthenticationPackage(hLsa, &name, pAuthPkg);
        LsaDeregisterLogonProcess(hLsa);
        return (st >= 0) ? S_OK : HRESULT_FROM_NT(st);
    }

    bool ResolveCredentialPath(std::wstring& outPath) noexcept
    {
        if (BtProximity::CP::GetBtProximityDataPath(BtProximity::CP::kCredFileName, outPath))
            return true;
        try
        {
            outPath.assign(BtProximity::CP::kCredPath);
            return true;
        }
        catch (...)
        {
            outPath.clear();
            return false;
        }
    }
}

namespace BtProximity::CP
{
    // Ref-counted listener session shared between BtProximityProvider and PipeThreadProc.
    // Ensures stopEvent is NEVER closed while PipeThreadProc is still alive, and keeps
    // provider alive via AddRef() until PipeThreadProc exits cleanly.
    struct BtProximityProvider::ListenerSession
    {
        BtProximityProvider* provider = nullptr;
        HANDLE stopEvent = nullptr;
        std::atomic<LONG> refCount{ 1 };

        void Release() noexcept
        {
            if (refCount.fetch_sub(1, std::memory_order_acq_rel) == 1)
            {
                if (stopEvent)
                {
                    CloseHandle(stopEvent);
                    stopEvent = nullptr;
                }
                delete this;
            }
        }
    };

    void SetModuleInstance(HINSTANCE hInst) noexcept
    {
        g_moduleInst.store(hInst, std::memory_order_release);
    }

    HINSTANCE GetModuleInstance() noexcept
    {
        return g_moduleInst.load(std::memory_order_acquire);
    }

    void DllAddRef() noexcept  { g_dllRefCount.fetch_add(1, std::memory_order_relaxed); }
    void DllRelease() noexcept { g_dllRefCount.fetch_sub(1, std::memory_order_acq_rel); }
    LONG GetDllRefCount() noexcept { return g_dllRefCount.load(std::memory_order_acquire); }

    // ------------------------------------------------------------------ BtProximityCredential
    BtProximityCredential::BtProximityCredential() noexcept
    {
        InitializeCriticalSection(&_lock);
        wcsncpy_s(_status, L"等待手机靠近...", _TRUNCATE);
        DllAddRef();
    }

    BtProximityCredential::~BtProximityCredential() noexcept
    {
        UnAdvise();
        SharedDeviceState* state = nullptr;
        EnterCriticalSection(&_lock);
        state = _sharedState;
        _sharedState = nullptr;
        LeaveCriticalSection(&_lock);
        if (state) state->Release();
        DeleteCriticalSection(&_lock);
        DllRelease();
    }

    HRESULT BtProximityCredential::Initialize(
        CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
        const wchar_t* userSid,
        const wchar_t* statusText,
        SharedDeviceState* sharedState) noexcept
    {
        SharedDeviceState* oldState = nullptr;
        if (sharedState) sharedState->AddRef();

        EnterCriticalSection(&_lock);
        _cpus = cpus;
        if (userSid) wcsncpy_s(_userSid, userSid, _TRUNCATE);
        else _userSid[0] = L'\0';
        if (statusText) wcsncpy_s(_status, statusText, _TRUNCATE);
        oldState = _sharedState;
        _sharedState = sharedState;
        LeaveCriticalSection(&_lock);

        if (oldState) oldState->Release();
        return S_OK;
    }

    void BtProximityCredential::SetUserSid(const wchar_t* userSid) noexcept
    {
        EnterCriticalSection(&_lock);
        if (userSid) wcsncpy_s(_userSid, userSid, _TRUNCATE);
        else _userSid[0] = L'\0';
        LeaveCriticalSection(&_lock);
    }

    void BtProximityCredential::UpdateStatus(const wchar_t* statusText) noexcept
    {
        DWORD cookie = 0;
        ICredentialProviderCredentialEvents* rawEv = nullptr;
        wchar_t statusCopy[128]{};

        EnterCriticalSection(&_lock);
        if (statusText) wcsncpy_s(_status, statusText, _TRUNCATE);
        wcsncpy_s(statusCopy, _status, _TRUNCATE);
        cookie = _credEventsCookie;
        if (cookie == 0 && _credEvents)
        {
            rawEv = _credEvents;
            rawEv->AddRef();
        }
        LeaveCriticalSection(&_lock);

        ICredentialProviderCredentialEvents* ev = rawEv;
        if (cookie != 0)
        {
            ev = GetFromGit<ICredentialProviderCredentialEvents>(cookie, IID_ICredentialProviderCredentialEvents);
        }
        if (ev)
        {
            ev->SetFieldString(this, static_cast<DWORD>(FieldId::Status), statusCopy);
            ev->Release();
        }
    }

    IFACEMETHODIMP_(ULONG) BtProximityCredential::AddRef()
    {
        return static_cast<ULONG>(InterlockedIncrement(&_refCount));
    }

    IFACEMETHODIMP_(ULONG) BtProximityCredential::Release()
    {
        ULONG c = static_cast<ULONG>(InterlockedDecrement(&_refCount));
        if (c == 0) delete this;
        return c;
    }

    IFACEMETHODIMP BtProximityCredential::QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential || riid == IID_ICredentialProviderCredential2)
        {
            *ppv = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP BtProximityCredential::Advise(ICredentialProviderCredentialEvents* pcpce)
    {
        DWORD newCookie = 0;
        ICredentialProviderCredentialEvents* rawFallback = nullptr;
        if (pcpce)
        {
            if (!RegisterInGit(pcpce, IID_ICredentialProviderCredentialEvents, &newCookie))
            {
                rawFallback = pcpce;
                rawFallback->AddRef();
            }
        }

        DWORD oldCookie = 0;
        ICredentialProviderCredentialEvents* oldRaw = nullptr;
        EnterCriticalSection(&_lock);
        oldCookie = _credEventsCookie;
        oldRaw = _credEvents;
        _credEventsCookie = newCookie;
        _credEvents = rawFallback;
        LeaveCriticalSection(&_lock);

        ReleaseEventRef(oldCookie, oldRaw);
        return S_OK;
    }

    IFACEMETHODIMP BtProximityCredential::UnAdvise()
    {
        DWORD oldCookie = 0;
        ICredentialProviderCredentialEvents* oldRaw = nullptr;
        EnterCriticalSection(&_lock);
        oldCookie = _credEventsCookie;
        oldRaw = _credEvents;
        _credEventsCookie = 0;
        _credEvents = nullptr;
        LeaveCriticalSection(&_lock);

        ReleaseEventRef(oldCookie, oldRaw);
        return S_OK;
    }

    IFACEMETHODIMP BtProximityCredential::SetSelected(BOOL* pbAutoLogon)
    {
        if (!pbAutoLogon) return E_POINTER;
        SharedDeviceState* state = nullptr;
        EnterCriticalSection(&_lock);
        state = _sharedState;
        if (state) state->AddRef();
        LeaveCriticalSection(&_lock);

        *pbAutoLogon = (state && state->IsNear()) ? TRUE : FALSE;
        if (state) state->Release();
        return S_OK;
    }

    IFACEMETHODIMP BtProximityCredential::SetDeselected() { return S_OK; }

    IFACEMETHODIMP BtProximityCredential::GetFieldState(
        DWORD dwFieldID,
        CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
    {
        if (!pcpfs || !pcpfis) return E_POINTER;
        if (dwFieldID >= static_cast<DWORD>(FieldId::Count)) return E_INVALIDARG;
        *pcpfs = CPFS_DISPLAY_IN_BOTH;
        *pcpfis = CPFIS_NONE;
        return S_OK;
    }

    IFACEMETHODIMP BtProximityCredential::GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz)
    {
        if (!ppwsz) return E_POINTER;
        *ppwsz = nullptr;
        switch (static_cast<FieldId>(dwFieldID))
        {
        case FieldId::Title:
            return DupStringCoTask(L"SynoConnect 蓝牙解锁", ppwsz);
        case FieldId::Status:
        {
            wchar_t copy[128]{};
            EnterCriticalSection(&_lock);
            wcsncpy_s(copy, _status, _TRUNCATE);
            LeaveCriticalSection(&_lock);
            return DupStringCoTask(copy, ppwsz);
        }
        default:
            return E_INVALIDARG;
        }
    }

    IFACEMETHODIMP BtProximityCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp)
    {
        if (!phbmp) return E_POINTER;
        *phbmp = nullptr;
        if (dwFieldID != static_cast<DWORD>(FieldId::TileImage)) return E_INVALIDARG;

        HINSTANCE hInst = BtProximity::CP::GetModuleInstance();
        if (!hInst) return E_FAIL;

        constexpr int kSize = 128;
        auto* hIcon = static_cast<HICON>(LoadImageW(
            hInst,
            MAKEINTRESOURCEW(101),
            IMAGE_ICON,
            kSize,
            kSize,
            LR_DEFAULTCOLOR));
        if (!hIcon) return HRESULT_FROM_WIN32(GetLastError());

        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = kSize;
        bmi.bmiHeader.biHeight = -kSize; // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void* bits = nullptr;
        HDC screenDc = GetDC(nullptr);
        HDC memDc = CreateCompatibleDC(screenDc);
        HBITMAP hBmp = CreateDIBSection(memDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (hBmp && memDc)
        {
            HGDIOBJ old = SelectObject(memDc, hBmp);
            if (bits) ZeroMemory(bits, static_cast<size_t>(kSize) * kSize * 4);
            DrawIconEx(memDc, 0, 0, hIcon, kSize, kSize, 0, nullptr, DI_NORMAL);
            SelectObject(memDc, old);
        }
        if (memDc) DeleteDC(memDc);
        if (screenDc) ReleaseDC(nullptr, screenDc);
        DestroyIcon(hIcon);

        if (!hBmp) return E_OUTOFMEMORY;
        *phbmp = hBmp;
        return S_OK;
    }

    IFACEMETHODIMP BtProximityCredential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*) { return E_NOTIMPL; }
    IFACEMETHODIMP BtProximityCredential::GetSubmitButtonValue(DWORD, DWORD*) { return E_NOTIMPL; }
    IFACEMETHODIMP BtProximityCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
    IFACEMETHODIMP BtProximityCredential::GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) { return E_NOTIMPL; }
    IFACEMETHODIMP BtProximityCredential::SetStringValue(DWORD, LPCWSTR) { return E_NOTIMPL; }
    IFACEMETHODIMP BtProximityCredential::SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
    IFACEMETHODIMP BtProximityCredential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
    IFACEMETHODIMP BtProximityCredential::CommandLinkClicked(DWORD) { return E_NOTIMPL; }

    IFACEMETHODIMP BtProximityCredential::GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        LPWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
    {
        if (!pcpgsr || !pcpcs) return E_POINTER;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        ZeroMemory(pcpcs, sizeof(*pcpcs));
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

        SharedDeviceState* state = nullptr;
        struct StateGuard { SharedDeviceState*& s; ~StateGuard() noexcept { if (s) s->Release(); } } stateGuard{ state };

        try
        {
            CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus = CPUS_INVALID;
            wchar_t userSid[128]{};

            EnterCriticalSection(&_lock);
            cpus = _cpus;
            wcsncpy_s(userSid, _userSid, _TRUNCATE);
            state = _sharedState;
            if (state) state->AddRef();
            LeaveCriticalSection(&_lock);

            if (!state || !state->IsNear())
            {
                if (ppwszOptionalStatusText) DupStringCoTask(L"等待手机靠近,或使用密码手动登录", ppwszOptionalStatusText);
                return S_OK;
            }

            if (!IsSupportedUsageScenario(cpus) || userSid[0] == L'\0')
            {
                state->SetNear(false);
                if (ppwszOptionalStatusText) DupStringCoTask(L"当前登录场景不支持自动解锁,请使用密码手动登录", ppwszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
                return S_OK;
            }

            std::wstring credPath;
            ResolveCredentialPath(credPath); // Fallback path; LSA Secrets (L$BtProximity.Cred.v1) tried first.
            UnlockCredential cred;
            if (!LoadUnlockCredential(credPath.empty() ? nullptr : credPath.c_str(), cred))
            {
                state->SetNear(false);
                if (ppwszOptionalStatusText) DupStringCoTask(L"未找到解锁凭据,请使用密码手动登录", ppwszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
                return S_OK;
            }

            // Ensure the stored credential matches the locked user SID to avoid cross-user logon or lockout.
            std::wstring credSid;
            if (!ResolveCredentialUserSid(cred, credSid) || _wcsicmp(credSid.c_str(), userSid) != 0)
            {
                cred.Clear();
                state->SetNear(false);
                if (ppwszOptionalStatusText) DupStringCoTask(L"解锁凭据与当前账户不匹配,请使用密码手动登录", ppwszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
                return S_OK;
            }

            ULONG authPkg = 0;
            HRESULT hr = LookupNegotiatePackage(&authPkg);
            if (FAILED(hr))
            {
                cred.Clear();
                state->SetNear(false);
                return hr;
            }

            BYTE* rgb = nullptr;
            DWORD cb = 0;
            hr = PackKerbUnlockLogon(cred, cpus, &rgb, &cb);
            cred.Clear(); // Wipe plaintext immediately after packing!
            if (FAILED(hr))
            {
                state->SetNear(false);
                return hr;
            }

            // Consume near state on submission so a single DeviceNear triggers at most one logon attempt.
            state->SetNear(false);
            pcpcs->ulAuthenticationPackage = authPkg;
            pcpcs->clsidCredentialProvider = CLSID_BtProximityCP;
            pcpcs->cbSerialization = cb;
            pcpcs->rgbSerialization = rgb;
            *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
            return S_OK;
        }
        catch (...)
        {
            if (state) state->SetNear(false);
            return E_FAIL;
        }
    }

    IFACEMETHODIMP BtProximityCredential::ReportResult(
        NTSTATUS ntsStatus,
        NTSTATUS,
        LPWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
    {
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

        if (ntsStatus < 0)
        {
            SharedDeviceState* state = nullptr;
            EnterCriticalSection(&_lock);
            state = _sharedState;
            if (state) state->AddRef();
            wcsncpy_s(_status, L"自动解锁失败,请使用密码手动登录", _TRUNCATE);
            LeaveCriticalSection(&_lock);

            if (state)
            {
                state->SetNear(false);
                state->Release();
            }
            if (ppwszOptionalStatusText) DupStringCoTask(L"自动解锁失败,请使用密码手动登录", ppwszOptionalStatusText);
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
        }
        return S_OK;
    }

    IFACEMETHODIMP BtProximityCredential::GetUserSid(LPWSTR* sid)
    {
        if (!sid) return E_POINTER;
        *sid = nullptr;
        wchar_t copy[128]{};
        EnterCriticalSection(&_lock);
        wcsncpy_s(copy, _userSid, _TRUNCATE);
        LeaveCriticalSection(&_lock);
        return (copy[0] != L'\0') ? DupStringCoTask(copy, sid) : S_FALSE;
    }

    // ------------------------------------------------------------------ BtProximityProvider
    BtProximityProvider::BtProximityProvider() noexcept
    {
        InitializeCriticalSection(&_lock);
        wcsncpy_s(_statusText, L"等待手机靠近...", _TRUNCATE);
        _sharedState = new (std::nothrow) SharedDeviceState();
        DllAddRef();
    }

    BtProximityProvider::~BtProximityProvider() noexcept
    {
        StopPipeListener();

        BtProximityCredential* cred = nullptr;
        ICredentialProviderUserArray* userArray = nullptr;
        DWORD eventsCookie = 0;
        ICredentialProviderEvents* events = nullptr;
        SharedDeviceState* state = nullptr;

        EnterCriticalSection(&_lock);
        cred = _credential; _credential = nullptr;
        userArray = _userArray; _userArray = nullptr;
        eventsCookie = _eventsCookie; _eventsCookie = 0;
        events = _events; _events = nullptr;
        _adviseContext = 0;
        state = _sharedState; _sharedState = nullptr;
        LeaveCriticalSection(&_lock);

        // Release all COM references outside _lock to prevent reentrancy deadlocks.
        ReleaseEventRef(eventsCookie, events);
        if (cred) cred->Release();
        if (userArray) userArray->Release();
        if (state) state->Release();

        DeleteCriticalSection(&_lock);
        DllRelease();
    }

    IFACEMETHODIMP_(ULONG) BtProximityProvider::AddRef()
    {
        return static_cast<ULONG>(InterlockedIncrement(&_refCount));
    }

    IFACEMETHODIMP_(ULONG) BtProximityProvider::Release()
    {
        ULONG c = static_cast<ULONG>(InterlockedDecrement(&_refCount));
        if (c == 0) delete this;
        return c;
    }

    IFACEMETHODIMP BtProximityProvider::QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider)
        {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        if (riid == IID_ICredentialProviderSetUserArray)
        {
            *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP BtProximityProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
    {
        try
        {
            // Support both workstation unlock and CPUS_LOGON (Win11 multi-user lock screen uses CPUS_LOGON).
            if (!IsSupportedUsageScenario(cpus))
            {
                return E_NOTIMPL;
            }
            EnterCriticalSection(&_lock);
            _cpus = cpus;
            LeaveCriticalSection(&_lock);
            return S_OK;
        }
        catch (...) { return E_FAIL; }
    }

    IFACEMETHODIMP BtProximityProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP BtProximityProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext)
    {
        try
        {
            if (!pcpe)
            {
                return UnAdvise();
            }

            DWORD newCookie = 0;
            ICredentialProviderEvents* rawFallback = nullptr;
            if (!RegisterInGit(pcpe, IID_ICredentialProviderEvents, &newCookie))
            {
                rawFallback = pcpe;
                rawFallback->AddRef();
            }

            DWORD oldCookie = 0;
            ICredentialProviderEvents* oldEvents = nullptr;

            EnterCriticalSection(&_lock);
            oldCookie = _eventsCookie;
            oldEvents = _events;
            _eventsCookie = newCookie;
            _events = rawFallback;
            _adviseContext = upAdviseContext;
            LeaveCriticalSection(&_lock);

            ReleaseEventRef(oldCookie, oldEvents);
            StartPipeListener();
            return S_OK;
        }
        catch (...) { return E_FAIL; }
    }

    IFACEMETHODIMP BtProximityProvider::UnAdvise()
    {
        DWORD oldCookie = 0;
        ICredentialProviderEvents* oldEvents = nullptr;
        ListenerSession* oldSession = nullptr;
        HANDLE oldThread = nullptr;

        EnterCriticalSection(&_lock);
        oldCookie = _eventsCookie;
        oldEvents = _events;
        _eventsCookie = 0;
        _events = nullptr;
        _adviseContext = 0;

        oldSession = _session;
        oldThread = _pipeThread;
        _session = nullptr;
        _pipeThread = nullptr;
        if (oldSession && oldSession->stopEvent)
        {
            SetEvent(oldSession->stopEvent);
        }
        LeaveCriticalSection(&_lock);

        ReleaseEventRef(oldCookie, oldEvents);
        FinishStopListener(oldSession, oldThread);
        return S_OK;
    }

    IFACEMETHODIMP BtProximityProvider::GetFieldDescriptorCount(DWORD* pdwCount)
    {
        if (!pdwCount) return E_POINTER;
        *pdwCount = static_cast<DWORD>(FieldId::Count);
        return S_OK;
    }

    IFACEMETHODIMP BtProximityProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
    {
        if (!ppcpfd) return E_POINTER;
        *ppcpfd = nullptr;
        if (dwIndex >= static_cast<DWORD>(FieldId::Count)) return E_INVALIDARG;

        auto* fd = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!fd) return E_OUTOFMEMORY;
        ZeroMemory(fd, sizeof(*fd));
        fd->dwFieldID = dwIndex;
        switch (static_cast<FieldId>(dwIndex))
        {
        case FieldId::TileImage:
            fd->cpft = CPFT_TILE_IMAGE;
            fd->guidFieldType = GUID_NULL;
            break;
        case FieldId::Title:
            fd->cpft = CPFT_LARGE_TEXT;
            fd->guidFieldType = GUID_NULL;
            break;
        case FieldId::Status:
        default:
            fd->cpft = CPFT_SMALL_TEXT;
            fd->guidFieldType = GUID_NULL;
            break;
        }
        const wchar_t* label = (dwIndex == static_cast<DWORD>(FieldId::Status)) ? L"Status" : L"SynoConnect";
        HRESULT hr = DupStringCoTask(label, &fd->pszLabel);
        if (FAILED(hr))
        {
            CoTaskMemFree(fd);
            return hr;
        }
        *ppcpfd = fd;
        return S_OK;
    }

    IFACEMETHODIMP BtProximityProvider::SetUserArray(ICredentialProviderUserArray* users)
    {
        try
        {
            if (!users)
            {
                ICredentialProviderUserArray* oldArray = nullptr;
                BtProximityCredential* cred = nullptr;
                EnterCriticalSection(&_lock);
                oldArray = _userArray;
                _userArray = nullptr;
                _targetUserSid[0] = L'\0';
                cred = _credential;
                if (cred) cred->AddRef();
                LeaveCriticalSection(&_lock);

                if (oldArray) oldArray->Release();
                if (cred) { cred->SetUserSid(nullptr); cred->Release(); }
                return E_INVALIDARG;
            }

            // Enumerate user SIDs outside _lock to avoid holding lock across external COM calls.
            std::vector<std::wstring> sids;
            DWORD count = 0;
            if (SUCCEEDED(users->GetCount(&count)) && count > 0)
            {
                sids.reserve(count);
                for (DWORD i = 0; i < count; ++i)
                {
                    ICredentialProviderUser* u = nullptr;
                    if (SUCCEEDED(users->GetAt(i, &u)) && u)
                    {
                        LPWSTR sid = nullptr;
                        if (SUCCEEDED(u->GetSid(&sid)) && sid)
                        {
                            if (sid[0] != L'\0') sids.emplace_back(sid);
                            CoTaskMemFree(sid);
                        }
                        u->Release();
                    }
                }
            }

            std::wstring chosenSid;
            if (sids.size() == 1)
            {
                chosenSid = sids[0];
            }
            else if (sids.size() > 1)
            {
                // Multi-user screen: match the SID belonging to the stored unlock credential
                // instead of blindly attaching to users->GetAt(0).
                std::wstring credPath;
                ResolveCredentialPath(credPath);
                UnlockCredential cred;
                std::wstring credSid;
                if (LoadUnlockCredential(credPath.empty() ? nullptr : credPath.c_str(), cred))
                {
                    ResolveCredentialUserSid(cred, credSid);
                    cred.Clear();
                }
                if (!credSid.empty())
                {
                    for (const auto& s : sids)
                    {
                        if (_wcsicmp(s.c_str(), credSid.c_str()) == 0)
                        {
                            chosenSid = s;
                            break;
                        }
                    }
                }
            }

            users->AddRef();
            ICredentialProviderUserArray* oldArray = nullptr;
            BtProximityCredential* credObj = nullptr;

            EnterCriticalSection(&_lock);
            oldArray = _userArray;
            _userArray = users;
            if (!chosenSid.empty())
                wcsncpy_s(_targetUserSid, chosenSid.c_str(), _TRUNCATE);
            else
                _targetUserSid[0] = L'\0';
            credObj = _credential;
            if (credObj) credObj->AddRef();
            LeaveCriticalSection(&_lock);

            if (oldArray) oldArray->Release();
            if (credObj)
            {
                credObj->SetUserSid(chosenSid.empty() ? nullptr : chosenSid.c_str());
                credObj->Release();
            }
            return S_OK;
        }
        catch (...) { return E_FAIL; }
    }

    IFACEMETHODIMP BtProximityProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault)
    {
        if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;
        *pdwCount = 0;
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;

        try
        {
            CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus = CPUS_INVALID;
            wchar_t targetSid[128]{};
            bool needCreate = false;
            SharedDeviceState* state = nullptr;

            EnterCriticalSection(&_lock);
            cpus = _cpus;
            wcsncpy_s(targetSid, _targetUserSid, _TRUNCATE);
            needCreate = (_credential == nullptr);
            state = _sharedState;
            if (state) state->AddRef();
            LeaveCriticalSection(&_lock);

            struct StateGuard { SharedDeviceState*& s; ~StateGuard() noexcept { if (s) s->Release(); } } stateGuard{ state };

            if (!IsSupportedUsageScenario(cpus)) return S_OK;
            if (targetSid[0] == L'\0') return S_OK;

            if (needCreate)
            {
                auto* newCred = new (std::nothrow) BtProximityCredential();
                if (!newCred) return E_OUTOFMEMORY;

                BtProximityCredential* discard = nullptr;
                EnterCriticalSection(&_lock);
                if (!_credential)
                {
                    // newCred is not published yet (no other thread can access it or hold its lock).
                    newCred->Initialize(_cpus, _targetUserSid, _statusText, _sharedState);
                    _credential = newCred;
                }
                else
                {
                    discard = newCred;
                }
                LeaveCriticalSection(&_lock);

                if (discard) discard->Release();
            }

            *pdwCount = 1;
            if (state && state->IsNear())
            {
                *pdwDefault = 0;
                *pbAutoLogonWithDefault = TRUE;
            }
            return S_OK;
        }
        catch (...) { return E_FAIL; }
    }

    IFACEMETHODIMP BtProximityProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc)
    {
        if (!ppcpc) return E_POINTER;
        *ppcpc = nullptr;
        if (dwIndex != 0) return E_INVALIDARG;

        BtProximityCredential* cred = nullptr;
        EnterCriticalSection(&_lock);
        if (_credential)
        {
            cred = _credential;
            cred->AddRef();
        }
        LeaveCriticalSection(&_lock);

        if (!cred) return E_INVALIDARG;
        HRESULT hr = cred->QueryInterface(IID_ICredentialProviderCredential, reinterpret_cast<void**>(ppcpc));
        cred->Release();
        return hr;
    }

    void BtProximityProvider::NotifyChanged(ListenerSession* session, bool nearNow, const wchar_t* text) noexcept
    {
        if (!session || !session->stopEvent) return;
        if (WaitForSingleObject(session->stopEvent, 0) == WAIT_OBJECT_0) return;

        BtProximityCredential* cred = nullptr;
        DWORD eventsCookie = 0;
        ICredentialProviderEvents* rawEv = nullptr;
        UINT_PTR ctx = 0;
        bool nearChanged = false;
        bool textChanged = false;

        EnterCriticalSection(&_lock);
        if (_session != session)
        {
            LeaveCriticalSection(&_lock);
            return;
        }

        bool prevNear = _sharedState ? _sharedState->IsNear() : false;
        nearChanged = (nearNow != prevNear);
        textChanged = (text != nullptr && std::wcscmp(_statusText, text) != 0);

        if (!nearChanged && !textChanged)
        {
            LeaveCriticalSection(&_lock);
            return;
        }

        if (_sharedState) _sharedState->SetNear(nearNow);
        if (text) wcsncpy_s(_statusText, text, _TRUNCATE);

        if (_credential)
        {
            cred = _credential;
            cred->AddRef();
        }

        // Only trigger LogonUI CredentialsChanged when near state actually transitions;
        // status-only text changes update via SetFieldString without resetting password focus.
        if (nearChanged)
        {
            eventsCookie = _eventsCookie;
            ctx = _adviseContext;
            if (eventsCookie == 0 && _events)
            {
                rawEv = _events;
                rawEv->AddRef();
            }
        }
        LeaveCriticalSection(&_lock);

        if (cred)
        {
            cred->UpdateStatus(text);
            cred->Release();
        }

        if (nearChanged)
        {
            ICredentialProviderEvents* ev = rawEv;
            if (eventsCookie != 0)
            {
                ev = GetFromGit<ICredentialProviderEvents>(eventsCookie, IID_ICredentialProviderEvents);
            }
            if (ev)
            {
                ev->CredentialsChanged(ctx);
                ev->Release();
            }
        }
    }

    void BtProximityProvider::StartPipeListener() noexcept
    {
        BtProximityProvider* releaseProviderOnFail = nullptr;
        ListenerSession* cleanupSessionOnFail = nullptr;
        bool releaseDllOnFail = false;

        EnterCriticalSection(&_lock);
        if (_session != nullptr || _pipeThread != nullptr || (_eventsCookie == 0 && _events == nullptr))
        {
            LeaveCriticalSection(&_lock);
            return;
        }

        auto* session = new (std::nothrow) ListenerSession();
        if (!session)
        {
            LeaveCriticalSection(&_lock);
            return;
        }

        session->stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!session->stopEvent)
        {
            LeaveCriticalSection(&_lock);
            delete session;
            return;
        }

        // One ref owned by BtProximityProvider::_session, one ref owned by PipeThreadProc.
        session->refCount.store(2, std::memory_order_relaxed);
        session->provider = this;
        AddRef();
        DllAddRef();

        HANDLE hThread = CreateThread(nullptr, 0, PipeThreadProc, session, 0, nullptr);
        if (!hThread)
        {
            releaseProviderOnFail = session->provider;
            session->provider = nullptr;
            session->refCount.store(1, std::memory_order_relaxed);
            cleanupSessionOnFail = session;
            releaseDllOnFail = true;
        }
        else
        {
            _session = session;
            _pipeThread = hThread;
        }
        LeaveCriticalSection(&_lock);

        if (cleanupSessionOnFail) cleanupSessionOnFail->Release();
        if (releaseProviderOnFail) releaseProviderOnFail->Release();
        if (releaseDllOnFail) DllRelease();
    }

    void BtProximityProvider::StopPipeListener() noexcept
    {
        ListenerSession* oldSession = nullptr;
        HANDLE oldThread = nullptr;

        EnterCriticalSection(&_lock);
        oldSession = _session;
        oldThread = _pipeThread;
        _session = nullptr;
        _pipeThread = nullptr;
        if (oldSession && oldSession->stopEvent)
        {
            SetEvent(oldSession->stopEvent);
        }
        LeaveCriticalSection(&_lock);

        FinishStopListener(oldSession, oldThread);
    }

    void BtProximityProvider::FinishStopListener(ListenerSession* session, HANDLE hThread) noexcept
    {
        if (hThread)
        {
            // Bounded wait prevents deadlocking LogonUI if a callback is temporarily blocked;
            // session->stopEvent and provider stay alive via refcounting until PipeThreadProc exits.
            WaitForSingleObject(hThread, 2000);
            CloseHandle(hThread);
        }
        if (session)
        {
            session->Release();
        }
    }

    DWORD WINAPI BtProximityProvider::PipeThreadProc(LPVOID param) noexcept
    {
        auto* session = static_cast<ListenerSession*>(param);
        HRESULT hrCo = CoInitializeEx(nullptr, COINIT_MULTITHREADED);

        if (session)
        {
            BtProximityProvider* self = session->provider;
            if (self)
            {
                self->RunPipeLoop(session);
                session->provider = nullptr;
                self->Release();
            }
            session->Release();
        }

        if (SUCCEEDED(hrCo))
        {
            CoUninitialize();
        }
        DllRelease();
        return 0;
    }

    void BtProximityProvider::RunPipeLoop(ListenerSession* session) noexcept
    {
        if (!session || !session->stopEvent) return;
        HANDLE stopEvent = session->stopEvent;

        try
        {
            std::vector<uint8_t> key;
            struct KeyCleaner { std::vector<uint8_t>& k; ~KeyCleaner() noexcept { ZeroKey(k); } } keyCleaner{ key };

            std::wstring ipcKeyPath;
            if (!GetBtProximityDataPath(kIpcKeyFileName, ipcKeyPath))
                ipcKeyPath = kIpcKeyPath;

            IpcReplayGuard guard(5000);
            std::vector<uint8_t> frame;
            ULONGLONG lastKeyReloadMs = 0;
            std::vector<uint8_t> lastUnlockGrant;

            while (WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0)
            {
                if (key.empty() && !LoadIpcKey(ipcKeyPath.c_str(), key))
                {
                    NotifyChanged(session, false, L"服务未就绪,请使用密码手动登录");
                    WaitForSingleObject(stopEvent, 2000);
                    continue;
                }

                HANDLE hPipe = ConnectIpcPipe(kDefaultPipe, stopEvent, 2000, true);
                if (hPipe == INVALID_HANDLE_VALUE)
                {
                    NotifyChanged(session, false, L"服务不可用,请使用密码手动登录");
                    WaitForSingleObject(stopEvent, 1000);
                    continue;
                }

                guard.Reset();
                ULONGLONG lastValidActivityMs = GetTickCount64();
                bool timedOut = false;
                bool syncedConnectedStatus = false;

                while (WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0)
                {
                    ULONGLONG nowTick = GetTickCount64();
                    ULONGLONG elapsed = nowTick - lastValidActivityMs;
                    if (elapsed >= kIpcHeartbeatTimeoutMs)
                    {
                        timedOut = true;
                        break;
                    }
                    DWORD remainMs = static_cast<DWORD>(kIpcHeartbeatTimeoutMs - elapsed);

                    IpcDecodeError rerr = ReadFramedPacket(hPipe, frame, stopEvent, remainMs);
                    if (rerr == IpcDecodeError::Timeout)
                    {
                        timedOut = true;
                        break;
                    }
                    if (rerr != IpcDecodeError::None)
                    {
                        break;
                    }

                    IpcDecodedMessage msg;
                    IpcDecodeError derr = DecodeIpcFrame(key.data(), key.size(), frame.data(), frame.size(), msg);
                    if (derr == IpcDecodeError::BadMac)
                    {
                        // Rate-limited reload of ipc.bin in case the service rotated the key.
                        ULONGLONG t = GetTickCount64();
                        if (lastKeyReloadMs == 0 || (t - lastKeyReloadMs) >= 2000)
                        {
                            lastKeyReloadMs = t;
                            std::vector<uint8_t> newKey;
                            if (LoadIpcKey(ipcKeyPath.c_str(), newKey))
                            {
                                key.swap(newKey);
                                ZeroKey(newKey);
                                derr = DecodeIpcFrame(key.data(), key.size(), frame.data(), frame.size(), msg);
                            }
                        }
                    }
                    if (derr != IpcDecodeError::None)
                        continue;

                    if (guard.Check(msg.seq, msg.timestampMs, NowUnixMs()) != IpcDecodeError::None)
                        continue;

                    lastValidActivityMs = GetTickCount64();

                    switch (static_cast<IpcType>(msg.type))
                    {
                    case IpcType::DeviceNear:
                        // Retried frames keep the same grant ID across pipe reconnects.
                        if (!msg.payload.empty())
                        {
                            if (msg.payload.size() != 16 || msg.payload == lastUnlockGrant)
                                break;
                            lastUnlockGrant = msg.payload;
                        }
                        syncedConnectedStatus = true;
                        NotifyChanged(session, true, L"手机已靠近,正在解锁");
                        break;
                    case IpcType::DeviceAway:
                        syncedConnectedStatus = true;
                        NotifyChanged(session, false, L"等待手机靠近");
                        break;
                    case IpcType::Heartbeat:
                    case IpcType::Status:
                        if (!syncedConnectedStatus)
                        {
                            syncedConnectedStatus = true;
                            if (!_sharedState || !_sharedState->IsNear())
                            {
                                NotifyChanged(session, false, L"等待手机靠近");
                            }
                        }
                        break;
                    default:
                        break;
                    }
                }

                CloseHandle(hPipe);

                if (WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0)
                {
                    NotifyChanged(
                        session,
                        false,
                        timedOut ? L"服务心跳超时,请使用密码手动登录" : L"等待手机靠近");
                    WaitForSingleObject(stopEvent, timedOut ? 1000 : 500);
                }
            }
        }
        catch (...)
        {
            // Never allow C++ exceptions to escape noexcept / thread boundary into LogonUI.exe.
        }
    }
}
