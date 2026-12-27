#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <stdio.h>

#pragma comment(lib, "msi.lib")

int wmain(int argc, wchar_t** argv)
{
    if (argc < 4)
    {
        wprintf(L"Usage: MakeTransform <base_zh.msi> <target_en.msi> <out.mst>\n");
        return 1;
    }

    MSIHANDLE hBase = 0, hTarget = 0;
    UINT r = MsiOpenDatabaseW(argv[1], MSIDBOPEN_READONLY, &hBase);
    if (r != ERROR_SUCCESS) { wprintf(L"MsiOpenDatabase(base) failed: %u\n", r); return 2; }

    r = MsiOpenDatabaseW(argv[2], MSIDBOPEN_READONLY, &hTarget);
    if (r != ERROR_SUCCESS) { MsiCloseHandle(hBase); wprintf(L"MsiOpenDatabase(target) failed: %u\n", r); return 3; }

    r = MsiDatabaseGenerateTransformW(hTarget, hBase, argv[3], 0, 0);
    if (r != ERROR_SUCCESS)
    {
        MsiCloseHandle(hTarget);
        MsiCloseHandle(hBase);
        wprintf(L"MsiDatabaseGenerateTransform failed: %u\n", r);
        return 4;
    }

    r = MsiCreateTransformSummaryInfoW(hTarget, hBase, argv[3], 0, 0);
    MsiCloseHandle(hTarget);
    MsiCloseHandle(hBase);
    if (r != ERROR_SUCCESS)
    {
        wprintf(L"MsiCreateTransformSummaryInfo failed: %u\n", r);
        return 5;
    }

    return 0;
}
