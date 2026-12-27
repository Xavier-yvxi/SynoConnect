# Third-Party Open-Source Notices

SynoConnect (BtProximity) uses or interoperates with the following permissive open-source libraries, toolchains, and protocol specifications. None of the dependencies impose copyleft (GPL / AGPL) source-disclosure obligations on SynoConnect.

---

## 1. Windows / .NET Dependencies

| Component | License | Upstream Project |
| --- | --- | --- |
| **.NET Runtime & Libraries (`Microsoft.Extensions.Hosting.WindowsServices`, `System.Security.Cryptography.ProtectedData`, `System.ServiceProcess.ServiceController`)** | MIT License | https://github.com/dotnet/runtime |
| **Windows App SDK / WinUI 3 (`Microsoft.WindowsAppSDK`)** | MIT License & Microsoft Windows App SDK License | https://github.com/microsoft/WindowsAppSDK |
| **QRCoder (`QRCoder 1.6.0`)** | MIT License — Copyright (c) Raffael Herrmann | https://github.com/codebude/QRCoder |
| **xUnit.net v3 (`xunit.v3`, test-only)** | Apache License 2.0 | https://github.com/xunit/xunit |
| **WiX Toolset v4 (build-time installer toolchain)** | Microsoft Reciprocal License (MS-RL) | https://wixtoolset.org/ |

---

## 2. Android Dependencies

| Component | License | Upstream Project |
| --- | --- | --- |
| **AndroidX Core, Activity & Jetpack Compose (Material 3, UI, Foundation)** | Apache License 2.0 — Copyright (c) The Android Open Source Project | https://developer.android.com/jetpack |
| **Kotlin Standard Library** | Apache License 2.0 — Copyright (c) JetBrains s.r.o. | https://github.com/JetBrains/kotlin |
| **ZXing Android Embedded (`com.journeyapps:zxing-android-embedded:4.3.0`) & ZXing Core** | Apache License 2.0 — Copyright (c) Journey Mobile / ZXing Authors | https://github.com/journeyapps/zxing-android-embedded |
| **Gradle Wrapper (`gradle-wrapper.jar`)** | Apache License 2.0 — Copyright (c) Gradle Inc. | https://github.com/gradle/gradle |
| **JUnit 4 (`junit:junit:4.13.2`, test-only)** | Eclipse Public License 1.0 (test-only, not distributed in APK) | https://junit.org/junit4/ |

---

## 3. Interoperability Protocol Specifications

- **LocalSend Protocol v2** (`src/Protocol/LocalSendProtocol.cs`): Independent clean-room C# receiver implementation of the open-source LocalSend Protocol v2 specification (https://github.com/localsend/protocol, MIT License — Copyright (c) Tien Do Nam).

---

## License Texts Summary

- **MIT License**: Permission is granted, free of charge, to deal in the Software without restriction, subject to inclusion of the copyright notice and permission notice. Provided "AS IS", without warranty of any kind.
- **Apache License 2.0**: Licensed under the Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0). Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
