// BtProximityCP.h
// V2 Credential Provider for BtProximity (Windows 10/11).
// Do NOT register on a production host machine before VM validation.
// See docs/cp-guide.md and docs/protocol.md §4 for architecture and rescue steps.

#pragma once

#include <windows.h>
#include <credentialprovider.h>
#include <atomic>
#include <cstdint>

namespace BtProximity::CP
{
    // {B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}
    // Keep in sync with tools/register-cp.ps1 and tools/unregister-cp.ps1.
    inline constexpr GUID CLSID_BtProximityCP = {
        0xb7d1a0c2, 0x5e3f, 0x4a6b,
        { 0x9c, 0x8d, 0x1f, 0x2e, 0x3a, 0x4b, 0x5c, 0x6d }
    };

    // Fallback paths used only if SHGetKnownFolderPath(FOLDERID_ProgramData) fails.
    inline constexpr wchar_t kIpcKeyPath[] = L"C:\\ProgramData\\BtProximity\\ipc.bin";
    inline constexpr wchar_t kCredPath[]   = L"C:\\ProgramData\\BtProximity\\credentials.bin";

    enum class IpcType : uint8_t
    {
        DeviceNear = 1,
        DeviceAway = 2,
        Status     = 3,
        Heartbeat  = 4,
    };

    enum class FieldId : DWORD
    {
        TileImage = 0,
        Title     = 1,
        Status    = 2,
        Count     = 3,
    };

    void SetModuleInstance(HINSTANCE hInst) noexcept;
    HINSTANCE GetModuleInstance() noexcept;
    void DllAddRef() noexcept;
    void DllRelease() noexcept;
    LONG GetDllRefCount() noexcept;

    // Single source of truth for device-near proximity state shared between
    // BtProximityProvider and BtProximityCredential so they can never desync.
    struct SharedDeviceState
    {
        std::atomic<LONG> deviceNear{ 0 };
        std::atomic<LONG> refCount{ 1 };

        void AddRef() noexcept
        {
            refCount.fetch_add(1, std::memory_order_relaxed);
        }

        void Release() noexcept
        {
            if (refCount.fetch_sub(1, std::memory_order_acq_rel) == 1)
                delete this;
        }

        bool IsNear() const noexcept
        {
            return deviceNear.load(std::memory_order_acquire) != 0;
        }

        void SetNear(bool nearNow) noexcept
        {
            deviceNear.store(nearNow ? 1 : 0, std::memory_order_release);
        }
    };

    class BtProximityCredential final : public ICredentialProviderCredential2
    {
    public:
        BtProximityCredential() noexcept;
        ~BtProximityCredential() noexcept;

        HRESULT Initialize(
            CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
            const wchar_t* userSid,
            const wchar_t* statusText,
            SharedDeviceState* sharedState) noexcept;

        void SetUserSid(const wchar_t* userSid) noexcept;
        void UpdateStatus(const wchar_t* statusText) noexcept;

        // IUnknown
        IFACEMETHODIMP_(ULONG) AddRef() override;
        IFACEMETHODIMP_(ULONG) Release() override;
        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;

        // ICredentialProviderCredential
        IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override;
        IFACEMETHODIMP UnAdvise() override;
        IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override;
        IFACEMETHODIMP SetDeselected() override;
        IFACEMETHODIMP GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override;
        IFACEMETHODIMP GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz) override;
        IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) override;
        IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, LPWSTR* ppwszLabel) override;
        IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override;
        IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem) override;
        IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, LPWSTR* ppwszItem) override;
        IFACEMETHODIMP SetStringValue(DWORD dwFieldID, LPCWSTR pwz) override;
        IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked) override;
        IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem) override;
        IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) override;
        IFACEMETHODIMP GetSerialization(
            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
            LPWSTR* ppwszOptionalStatusText,
            CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
        IFACEMETHODIMP ReportResult(
            NTSTATUS ntsStatus,
            NTSTATUS ntsSubstatus,
            LPWSTR* ppwszOptionalStatusText,
            CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;

        // ICredentialProviderCredential2
        IFACEMETHODIMP GetUserSid(LPWSTR* sid) override;

    private:
        LONG _refCount = 1;
        CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus = CPUS_INVALID;
        DWORD _credEventsCookie = 0;
        ICredentialProviderCredentialEvents* _credEvents = nullptr;
        SharedDeviceState* _sharedState = nullptr;
        CRITICAL_SECTION _lock{};
        wchar_t _userSid[128]{};
        wchar_t _status[128]{};
    };

    class BtProximityProvider final : public ICredentialProvider, public ICredentialProviderSetUserArray
    {
    public:
        BtProximityProvider() noexcept;
        ~BtProximityProvider() noexcept;

        // IUnknown
        IFACEMETHODIMP_(ULONG) AddRef() override;
        IFACEMETHODIMP_(ULONG) Release() override;
        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;

        // ICredentialProvider
        IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
        IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
        IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
        IFACEMETHODIMP UnAdvise() override;
        IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
        IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
        IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override;
        IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

        // ICredentialProviderSetUserArray
        IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

    private:
        struct ListenerSession;

        void StartPipeListener() noexcept;
        void StopPipeListener() noexcept;
        static void FinishStopListener(ListenerSession* session, HANDLE hThread) noexcept;
        static DWORD WINAPI PipeThreadProc(LPVOID param) noexcept;
        void RunPipeLoop(ListenerSession* session) noexcept;
        void NotifyChanged(ListenerSession* session, bool nearNow, const wchar_t* text) noexcept;

        LONG _refCount = 1;
        CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus = CPUS_INVALID;
        CRITICAL_SECTION _lock{};
        DWORD _eventsCookie = 0;
        ICredentialProviderEvents* _events = nullptr;
        UINT_PTR _adviseContext = 0;
        ICredentialProviderUserArray* _userArray = nullptr;
        BtProximityCredential* _credential = nullptr;
        SharedDeviceState* _sharedState = nullptr;
        wchar_t _targetUserSid[128]{};
        wchar_t _statusText[128]{};

        ListenerSession* _session = nullptr;
        HANDLE _pipeThread = nullptr;
    };
}
