#pragma once

// mod16: Windows-side helpers for the ProxiFyre
// Split connection engine (driver detection, elevated launch /
// stop, prerequisite checks). Pure config/version logic lives in
// main/AppMode.hpp and is harness-tested; everything here needs a
// real Windows machine and is NOT covered by the harness.
//
// The engine runs as an elevated CONSOLE process from the portable
// proxifyre/ folder, never as the ProxiFyreService Windows
// service: a service install requires a protected Program Files
// location and would clobber a user's own ProxiFyre installation
// and config. Console mode reads app-config.json beside
// ProxiFyre.exe and logs to logs/ beside it.

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSettings>
#include <QString>
#include <QStringList>

#include "main/AppMode.hpp"

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
// mod26: iphlpapi/winsock headers pull urlmon.h, whose
// IUri::GetQuery collides with Nekoray's GetQuery macro
// (main/NekoRay_Utils.hpp) depending on include order.
#pragma push_macro("GetQuery")
#undef GetQuery
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <shellapi.h>
#include <winsvc.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h> // WinVerifyTrust (link wintrust)
#pragma pop_macro("GetQuery")
#endif

namespace NekoRay::appmode::win {

    inline QString ProxiFyreDir(const QString &appDir) {
        return appDir + "/" + ProxiFyreDirName();
    }
    inline QString ProxiFyreExePath(const QString &appDir) {
        return ProxiFyreDir(appDir) + "/ProxiFyre.exe";
    }
    inline QString ProxiFyreConfigPath(const QString &appDir) {
        return ProxiFyreDir(appDir) + "/app-config.json";
    }
    // Neither installer is bundled: the panel downloads the
    // official signed driver MSI (DriverMsiDownloadUrl) and, if
    // needed, the VC++ redistributable (VcRedistDownloadUrl) once
    // and caches them here, under config/ beside the other
    // per-install state. Reused for repair/uninstall while the
    // pinned SHA-256 still matches; never shipped in the ZIP.
    inline QString DriverMsiCacheDir(const QString &appDir) {
        return appDir + QStringLiteral("/config/proxifyre-driver");
    }
    inline QString DriverMsiPath(const QString &appDir) {
        return DriverMsiCacheDir(appDir) + "/" + DriverMsiFileName();
    }
    inline QString VcRedistPath(const QString &appDir) {
        return DriverMsiCacheDir(appDir) + "/" + VcRedistFileName();
    }

    inline QString EngineZipPath(const QString &appDir) {
        return DriverMsiCacheDir(appDir) + "/" + ProxiFyreZipFileName();
    }

    inline QString Sha256OfFile(const QString &path) {
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) return QString();
        QCryptographicHash hash(QCryptographicHash::Sha256);
        if (!hash.addData(&f)) return QString();
        return QString::fromLatin1(hash.result().toHex());
    }

    // Authenticode check of a downloaded installer, on top of
    // the pinned SHA-256: the file must carry a valid signature
    // chaining to a trusted root (the MSI is signed by its
    // publisher; Nekoray itself stays unsigned). Revocation is
    // not consulted (WTD_REVOKE_NONE) so an offline machine that
    // already has the cached installer is not blocked by a CRL
    // fetch; the pinned hash is the primary integrity gate.
#ifdef Q_OS_WIN
    inline bool VerifyAuthenticodeSignature(const QString &path,
                                            QString *errorOut = nullptr) {
        const QString native = QDir::toNativeSeparators(path);
        WINTRUST_FILE_INFO fileInfo = {};
        fileInfo.cbStruct = sizeof(fileInfo);
        fileInfo.pcwszFilePath = reinterpret_cast<LPCWSTR>(native.utf16());
        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WINTRUST_DATA data = {};
        data.cbStruct = sizeof(data);
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.pFile = &fileInfo;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        const LONG status = WinVerifyTrust(nullptr, &action, &data);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &action, &data);
        if (status == ERROR_SUCCESS) return true;
        if (errorOut) {
            *errorOut = QStringLiteral("Authenticode signature check failed "
                                       "(WinVerifyTrust 0x%1)")
                            .arg(quint32(status), 8, 16, QLatin1Char('0'));
        }
        return false;
    }
#else
    inline bool VerifyAuthenticodeSignature(const QString &,
                                            QString *errorOut = nullptr) {
        if (errorOut) *errorOut = QStringLiteral("Windows only");
        return false;
    }
#endif

    // Write via temp file + replace, keeping the previous content
    // as <path>.bak (the proxifyre folder is ours, but a user who
    // hand-edited app-config.json should not lose it silently).
    inline bool WriteFileAtomically(const QString &path, const QByteArray &data,
                                    QString *errorOut = nullptr) {
        const QString tmp = path + QStringLiteral(".nekoray-tmp");
        QFile::remove(tmp);
        QFile out(tmp);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate) ||
            out.write(data) != data.size()) {
            if (errorOut) *errorOut = QStringLiteral("cannot write %1").arg(tmp);
            out.close();
            QFile::remove(tmp);
            return false;
        }
        out.close();
        if (QFile::exists(path)) {
            const QString bak = path + QStringLiteral(".bak");
            QFile::remove(bak);
            QFile::copy(path, bak); // best effort
        }
#ifdef Q_OS_WIN
        if (MoveFileExW(reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(tmp).utf16()),
                        reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(path).utf16()),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return true;
        }
#endif
        QFile::remove(path);
        if (QFile::rename(tmp, path)) return true;
        if (errorOut) *errorOut = QStringLiteral("cannot replace %1").arg(path);
        QFile::remove(tmp);
        return false;
    }

    // ---- driver / prerequisite detection ----

    struct DriverStatus {
        enum class Kind { NotInstalled, Compatible, Incompatible };
        Kind kind = Kind::NotInstalled;
        DriverVersion version;   // ndisrd.sys file version, if read
        bool serviceRegistered = false; // HKLM\...\Services\NDISRD
        bool driverFilePresent = false; // System32\drivers\ndisrd.sys
    };

#ifdef Q_OS_WIN
    inline QString System32Dir() {
        wchar_t buf[MAX_PATH] = {};
        const UINT n = GetSystemDirectoryW(buf, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return QStringLiteral("C:/Windows/System32");
        return QDir::fromNativeSeparators(QString::fromWCharArray(buf, int(n)));
    }

    inline DriverVersion FileVersionOf(const QString &path) {
        const auto native = QDir::toNativeSeparators(path);
        DWORD handle = 0;
        const DWORD size = GetFileVersionInfoSizeW(
            reinterpret_cast<LPCWSTR>(native.utf16()), &handle);
        if (size == 0) return DriverVersion();
        QByteArray buf(int(size), 0);
        if (!GetFileVersionInfoW(reinterpret_cast<LPCWSTR>(native.utf16()), 0, size,
                                 buf.data())) {
            return DriverVersion();
        }
        VS_FIXEDFILEINFO *ffi = nullptr;
        UINT len = 0;
        if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID *>(&ffi), &len) ||
            ffi == nullptr || len < sizeof(VS_FIXEDFILEINFO)) {
            return DriverVersion();
        }
        return DriverVersionFromFileVersion(ffi->dwFileVersionMS, ffi->dwFileVersionLS);
    }

    inline DriverStatus QueryDriverStatus() {
        DriverStatus st;
        QSettings svc(QStringLiteral("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NDISRD"),
                      QSettings::NativeFormat);
        st.serviceRegistered = svc.contains(QStringLiteral("ImagePath")) ||
                               svc.contains(QStringLiteral("Start"));
        const QString sys = System32Dir() + QStringLiteral("/drivers/ndisrd.sys");
        st.driverFilePresent = QFile::exists(sys);
        if (st.driverFilePresent) st.version = FileVersionOf(sys);
        if (!st.serviceRegistered && !st.driverFilePresent) {
            st.kind = DriverStatus::Kind::NotInstalled;
        } else if (st.serviceRegistered && st.driverFilePresent &&
                   IsDriverVersionCompatible(st.version)) {
            st.kind = DriverStatus::Kind::Compatible;
        } else {
            // Partial install, unreadable version, or out of the
            // supported range: the panel offers Install driver,
            // which repairs/upgrades via the official MSI.
            st.kind = DriverStatus::Kind::Incompatible;
        }
        return st;
    }

    // A running ProxiFyreService (user's own install) would fight
    // our console engine over the same driver filters.
    inline bool IsProxiFyreServiceRunning() {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (scm == nullptr) return false;
        bool running = false;
        SC_HANDLE svc = OpenServiceW(scm, L"ProxiFyreService", SERVICE_QUERY_STATUS);
        if (svc != nullptr) {
            SERVICE_STATUS status = {};
            if (QueryServiceStatus(svc, &status)) {
                running = status.dwCurrentState == SERVICE_RUNNING ||
                          status.dwCurrentState == SERVICE_START_PENDING;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        return running;
    }

    inline bool IsVcRuntimeInstalled() {
        QSettings vc(QStringLiteral("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\VisualStudio\\"
                                    "14.0\\VC\\Runtimes\\x64"),
                     QSettings::NativeFormat);
        if (vc.value(QStringLiteral("Installed")).toInt() == 1) return true;
        // Registry entry can be absent for xcopy-deployed runtimes;
        // the DLLs socksify.dll actually loads are the real test.
        return QFile::exists(System32Dir() + QStringLiteral("/msvcp140.dll")) &&
               QFile::exists(System32Dir() + QStringLiteral("/vcruntime140.dll"));
    }

    inline int NetFrameworkRelease() {
        QSettings net(QStringLiteral("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\NET Framework "
                                     "Setup\\NDP\\v4\\Full"),
                      QSettings::NativeFormat);
        return net.value(QStringLiteral("Release")).toInt();
    }

    // mod26: DNS servers configured on the user's adapters, in
    // preference order (adapters with a gateway first). Used to
    // decide whether Split DNS can respect the system resolver
    // (public server, e.g. own AdGuard) or must fall back to
    // 1.1.1.1 (LAN/router resolver unreachable via the tunnel).
    // Loopback/TUN/TAP adapters are skipped so a VPN TUN DNS
    // does not masquerade as the adapter DNS.
    inline QStringList DetectSystemDnsServers() {
        QStringList withGateway, withoutGateway;
        ULONG size = 15000;
        QByteArray buffer;
        for (int attempt = 0; attempt < 3; attempt++) {
            buffer.resize(int(size));
            const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
            const DWORD rc = GetAdaptersAddresses(
                AF_UNSPEC, flags, nullptr,
                reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &size);
            if (rc == NO_ERROR) break;
            if (rc != ERROR_BUFFER_OVERFLOW) return {};
        }
        auto *adapter =
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
        for (; adapter != nullptr; adapter = adapter->Next) {
            if (adapter->OperStatus != IfOperStatusUp) continue;
            if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                adapter->IfType == IF_TYPE_TUNNEL)
                continue;
            const QString desc = QString::fromWCharArray(
                adapter->Description != nullptr ? adapter->Description : L"");
            if (desc.contains(QStringLiteral("TUN"), Qt::CaseInsensitive) ||
                desc.contains(QStringLiteral("TAP"), Qt::CaseInsensitive) ||
                desc.contains(QStringLiteral("WireGuard"), Qt::CaseInsensitive))
                continue;
            QStringList &bucket =
                adapter->FirstGatewayAddress != nullptr ? withGateway
                                                         : withoutGateway;
            for (auto *dns = adapter->FirstDnsServerAddress; dns != nullptr;
                 dns = dns->Next) {
                char text[64] = {};
                void *addr = nullptr;
                if (dns->Address.lpSockaddr->sa_family == AF_INET)
                    addr = &reinterpret_cast<sockaddr_in *>(
                                dns->Address.lpSockaddr)
                                ->sin_addr;
                else if (dns->Address.lpSockaddr->sa_family == AF_INET6)
                    addr = &reinterpret_cast<sockaddr_in6 *>(
                                dns->Address.lpSockaddr)
                                ->sin6_addr;
                if (addr == nullptr) continue;
                if (InetNtopA(dns->Address.lpSockaddr->sa_family, addr, text,
                              sizeof(text)) == nullptr)
                    continue;
                const QString server = QString::fromLatin1(text);
                if (!bucket.contains(server)) bucket << server;
            }
        }
        QStringList out = withGateway;
        for (const auto &server: withoutGateway)
            if (!out.contains(server)) out << server;
        return out;
    }
#else
    inline QString System32Dir() { return QStringLiteral("C:/Windows/System32"); }
    inline DriverStatus QueryDriverStatus() { return DriverStatus(); }
    inline bool IsProxiFyreServiceRunning() { return false; }
    inline bool IsVcRuntimeInstalled() { return false; }
    inline int NetFrameworkRelease() { return 0; }
    inline QStringList DetectSystemDnsServers() { return {}; }
#endif

    // ---- elevated process launch / stop ----

    // Handle is a Win32 HANDLE kept as void* so callers do not
    // need windows.h. ShellExecuteEx with SEE_MASK_NOCLOSEPROCESS
    // gives us a handle we can wait on (authoritative alive/exit
    // state) even though the child is elevated and we are not.
    struct ElevatedProcess {
        void *handle = nullptr;
        quint32 pid = 0;
        bool isValid() const { return handle != nullptr; }
    };

#ifdef Q_OS_WIN
    inline QString QuoteArg(const QString &arg) {
        if (!arg.contains(' ') && !arg.contains('"') && !arg.isEmpty()) return arg;
        auto a = arg;
        a.replace('"', QStringLiteral("\\\""));
        return QStringLiteral("\"") + a + QStringLiteral("\"");
    }

    // Launch elevated (UAC prompt). Blocks until the user answers
    // the UAC prompt, like WinCommander::runProcessElevated did.
    // showCmd: SW_HIDE for the engine, SW_SHOWNORMAL for installers.
    inline bool LaunchElevated(const QString &path, const QStringList &args,
                               const QString &workDir, int showCmd,
                               ElevatedProcess *out, QString *errorOut = nullptr) {
        QStringList quoted;
        for (const auto &a: args) quoted << QuoteArg(a);
        const QString params = quoted.join(' ');
        const QString nativePath = QDir::toNativeSeparators(path);
        const QString nativeDir = QDir::toNativeSeparators(workDir);
        SHELLEXECUTEINFOW shex = {};
        shex.cbSize = sizeof(shex);
        shex.fMask = SEE_MASK_NOCLOSEPROCESS;
        shex.lpVerb = L"runas";
        shex.lpFile = reinterpret_cast<LPCWSTR>(nativePath.utf16());
        shex.lpParameters = reinterpret_cast<LPCWSTR>(params.utf16());
        shex.lpDirectory = reinterpret_cast<LPCWSTR>(nativeDir.utf16());
        shex.nShow = showCmd;
        if (!ShellExecuteExW(&shex) || shex.hProcess == nullptr) {
            const DWORD err = GetLastError();
            if (errorOut) {
                *errorOut = err == ERROR_CANCELLED
                                ? QStringLiteral("administrator approval (UAC) was declined")
                                : QStringLiteral("could not launch %1 elevated (Windows error %2)")
                                      .arg(path).arg(err);
            }
            if (shex.hProcess != nullptr) CloseHandle(shex.hProcess);
            return false;
        }
        out->handle = shex.hProcess;
        out->pid = quint32(GetProcessId(shex.hProcess));
        return true;
    }

    inline bool ElevatedProcessAlive(const ElevatedProcess &proc) {
        if (!proc.isValid()) return false;
        return WaitForSingleObject(static_cast<HANDLE>(proc.handle), 0) == WAIT_TIMEOUT;
    }

    // Exit code, or -1 while still running / unknown.
    inline int ElevatedProcessExitCode(const ElevatedProcess &proc) {
        if (!proc.isValid() || ElevatedProcessAlive(proc)) return -1;
        DWORD code = 0;
        if (!GetExitCodeProcess(static_cast<HANDLE>(proc.handle), &code)) return -1;
        return int(code);
    }

    inline void CloseElevatedProcess(ElevatedProcess *proc) {
        if (proc->isValid()) CloseHandle(static_cast<HANDLE>(proc->handle));
        proc->handle = nullptr;
        proc->pid = 0;
    }

    // First try TerminateProcess on the handle ShellExecuteEx
    // handed us (the broker may have granted enough access); the
    // caller polls ElevatedProcessAlive and falls back to an
    // elevated taskkill if the process is still there.
    inline bool TryTerminateElevated(const ElevatedProcess &proc) {
        if (!proc.isValid()) return false;
        return TerminateProcess(static_cast<HANDLE>(proc.handle), 1) != FALSE;
    }

    inline bool LaunchElevatedTaskkill(quint32 pid, ElevatedProcess *out,
                                       QString *errorOut = nullptr) {
        return LaunchElevated(System32Dir() + QStringLiteral("/taskkill.exe"),
                              {QStringLiteral("/PID"), QString::number(pid),
                               QStringLiteral("/T"), QStringLiteral("/F")},
                              System32Dir(), SW_HIDE, out, errorOut);
    }
#else
    inline bool LaunchElevated(const QString &, const QStringList &, const QString &, int,
                               ElevatedProcess *, QString *errorOut = nullptr) {
        if (errorOut) *errorOut = QStringLiteral("Windows only");
        return false;
    }
    inline bool ElevatedProcessAlive(const ElevatedProcess &) { return false; }
    inline int ElevatedProcessExitCode(const ElevatedProcess &) { return -1; }
    inline void CloseElevatedProcess(ElevatedProcess *proc) {
        proc->handle = nullptr;
        proc->pid = 0;
    }
    inline bool TryTerminateElevated(const ElevatedProcess &) { return false; }
    inline bool LaunchElevatedTaskkill(quint32, ElevatedProcess *,
                                       QString *errorOut = nullptr) {
        if (errorOut) *errorOut = QStringLiteral("Windows only");
        return false;
    }
#endif


    // mod17: install the engine payload from the downloaded
    // official ProxiFyre ZIP (already size+SHA-256 verified by
    // the caller) into proxifyre/ beside nekoray.exe. Extraction
    // uses tar.exe (bsdtar, ships with Windows 10+; same tool
    // the app updater uses) into a staging folder; only the
    // pinned payload files are copied over (ProxiFyreUI etc.
    // stay out), each hash-verified after copying. LICENSE is
    // copied from beside nekoray.exe when present; NOTICE is
    // (re)written with the AGPL source offer. Existing
    // app-config.json / logs/ are never touched.
    inline bool InstallProxiFyrePayloadFromZip(const QString &zipPath,
                                               const QString &appDir,
                                               QString *errorOut = nullptr) {
        const QString staging = DriverMsiCacheDir(appDir) + "/engine-staging";
        QDir(staging).removeRecursively();
        if (!QDir().mkpath(staging) || !QDir().mkpath(ProxiFyreDir(appDir))) {
            if (errorOut) *errorOut = QStringLiteral("cannot create %1 (folder not writable?)").arg(staging);
            return false;
        }
        QProcess tar;
        tar.start(QStringLiteral("tar"),
                  {QStringLiteral("-xf"), QDir::toNativeSeparators(zipPath),
                   QStringLiteral("-C"), QDir::toNativeSeparators(staging)});
        if (!tar.waitForFinished(120000) ||
            tar.exitStatus() != QProcess::NormalExit || tar.exitCode() != 0) {
            if (errorOut) *errorOut = QStringLiteral("could not extract %1 with tar.exe").arg(zipPath);
            QDir(staging).removeRecursively();
            return false;
        }
        for (const auto &name: ProxiFyrePayloadFiles()) {
            if (name == QStringLiteral("NOTICE-ProxiFyre.txt")) continue;
            QString src = staging + "/" + name;
            if (!QFile::exists(src) &&
                name == QStringLiteral("LICENSE-ProxiFyre-AGPL-3.0.txt"))
                src = appDir + "/" + name; // shipped beside nekoray.exe
            const QString dst = ProxiFyreDir(appDir) + "/" + name;
            if (!QFile::exists(src)) {
                if (name == QStringLiteral("LICENSE-ProxiFyre-AGPL-3.0.txt"))
                    continue; // NOTICE carries the source offer
                if (errorOut) *errorOut = QStringLiteral("official ZIP is missing %1").arg(name);
                QDir(staging).removeRecursively();
                return false;
            }
            QFile::remove(dst);
            if (!QFile::copy(src, dst) ||
                Sha256OfFile(dst) != ProxiFyreFileSha256(name)) {
                if (errorOut) *errorOut = QStringLiteral("installed %1 failed SHA-256 verification").arg(name);
                QDir(staging).removeRecursively();
                return false;
            }
        }
        const QByteArray notice =
            "ProxiFyre v2.12.0 engine files in this folder are unmodified\n"
            "files from the official release ZIP ProxiFyre-v2.12.0-x64.zip\n"
            "(SHA-256 183487eb09737e3bf460aaa0f02d46d32c2011e97662efd263bf23d7753ecc5c),\n"
            "downloaded from https://github.com/wiresock/proxifyre/releases/tag/v2.12.0\n"
            "ProxiFyre is licensed under the GNU Affero General Public\n"
            "License v3.0 (AGPL-3.0); see LICENSE-ProxiFyre-AGPL-3.0.txt.\n"
            "Complete corresponding source code (AGPL-3.0 section 6):\n"
            "https://github.com/wiresock/proxifyre (tag v2.12.0).\n";
        QFile noticeFile(ProxiFyreDir(appDir) + "/NOTICE-ProxiFyre.txt");
        if (noticeFile.open(QIODevice::WriteOnly | QIODevice::Truncate))
            noticeFile.write(notice);
        QDir(staging).removeRecursively();
        return VerifyProxiFyreFiles(appDir).isEmpty();
    }

} // namespace NekoRay::appmode::win
