// dllmain.cpp
// SKELETON ONLY - COM DLL entry point and export stubs for BtProximityCP.dll.

#include "BtProximityCP.h"
#include <new>

namespace
{
    HINSTANCE g_hInstance = nullptr;

    class BtProximityClassFactory final : public IClassFactory
    {
    public:
        BtProximityClassFactory() noexcept
        {
            BtProximity::CP::DllAddRef();
        }

        ~BtProximityClassFactory() noexcept
        {
            BtProximity::CP::DllRelease();
        }

        IFACEMETHODIMP_(ULONG) AddRef() override
        {
            return static_cast<ULONG>(InterlockedIncrement(&_refCount));
        }

        IFACEMETHODIMP_(ULONG) Release() override
        {
            ULONG count = static_cast<ULONG>(InterlockedDecrement(&_refCount));
            if (count == 0)
            {
                delete this;
            }
            return count;
        }

        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == IID_IUnknown || riid == IID_IClassFactory)
            {
                *ppv = static_cast<IClassFactory*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (pUnkOuter != nullptr) return CLASS_E_NOAGGREGATION;

            auto* provider = new (std::nothrow) BtProximity::CP::BtProximityProvider();
            if (!provider) return E_OUTOFMEMORY;

            HRESULT hr = provider->QueryInterface(riid, ppv);
            provider->Release();
            return hr;
        }

        IFACEMETHODIMP LockServer(BOOL fLock) override
        {
            if (fLock)
                BtProximity::CP::DllAddRef();
            else
                BtProximity::CP::DllRelease();
            return S_OK;
        }

    private:
        LONG _refCount = 1;
    };
}

BOOL APIENTRY DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID /*lpReserved*/)
{
    switch (dwReason)
    {
    case DLL_PROCESS_ATTACH:
        g_hInstance = hInstance;
        BtProximity::CP::SetModuleInstance(hInstance);
        // Static CRT (/MT) requires thread attach/detach notifications; do not call DisableThreadLibraryCalls.
        break;
    case DLL_PROCESS_DETACH:
        break;
    default:
        break;
    }
    return TRUE;
}

STDAPI DllCanUnloadNow()
{
    return (BtProximity::CP::GetDllRefCount() == 0) ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (rclsid != BtProximity::CP::CLSID_BtProximityCP)
    {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    auto* factory = new (std::nothrow) BtProximityClassFactory();
    if (!factory) return E_OUTOFMEMORY;

    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}
