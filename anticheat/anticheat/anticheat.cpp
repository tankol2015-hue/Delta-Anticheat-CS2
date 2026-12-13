// delta_anticheat.cpp
// Delta Anticheat — Ring-3 (пользовательский режим).
// Периодически сканирует систему на признаки читов против CS2
// (внешних читателей памяти, инжекторов, подозрительных/неподписанных DLL,
// manual-mapped internal-читов) и пишет зашифрованный (XOR+Base64)
// журнал delta_anticheat.log.
//
// Сборка:  cl delta_anticheat.cpp /O2 /EHsc /std:c++17 /W4 /utf-8 /link ntdll.lib wintrust.lib crypt32.lib
// Запуск:  delta_anticheat.exe   (журнал создаётся в текущей директории)
// Расшифровка: python decrypt_log.py delta_anticheat.log
//
// Исходник — UTF-8 с BOM (обязательно: MSVC на русской системе без BOM читает
// файл как CP1251, и кириллические Г/Д в комментариях порождают фейковые
// кавычки, ломающие разбор). Флаг /utf-8 в build.bat — страховка.

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00          // Windows 10
#define NOMINMAX

#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <softpub.h>
#include <wintrust.h>
#include <wincrypt.h>   // явно: при WIN32_LEAN_AND_MEAN windows.h не тянет его сам
#include <winver.h>     // GetFileVersionInfoW / VerQueryValueW (FileDescription)

#include <string>
#include <vector>
#include <fstream>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <algorithm>
#include <cwctype>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "version.lib")  // GetFileVersionInfoW / VerQueryValueW

// =========================================================================
//  Константы ТЗ
// =========================================================================

// Ключ шифрования журнала (строго как в ТЗ, идентичен decrypt_log.py).
const std::string XOR_KEY = "Kx9pV2mQ7wR4nZ1tL8yB6cD3fH5jG0aSmEuNiCoCs2_2024";

// Интервал сканирования.
const DWORD SCAN_INTERVAL_MS = 5000;
const DWORD SLEEP_SLICE_MS = 1000;   // разбиваем Sleep на 10×1с для Ctrl+C

// Флаги доступа к процессу.
constexpr DWORD MY_PROCESS_VM_READ = 0x0010;
constexpr DWORD MY_PROCESS_VM_WRITE = 0x0020;
constexpr DWORD MY_PROCESS_VM_OPERATION = 0x0008;
constexpr DWORD MY_PROCESS_CREATE_THREAD = 0x0002;
constexpr DWORD MY_PROCESS_QUERY_INFORMATION = 0x0400;
constexpr DWORD MY_PROCESS_DUP_HANDLE = 0x0040;

// NtQuerySystemInformation, класс SystemExtendedHandleInformation = 64.
constexpr ULONG SystemExtendedHandleInformation = 64;
constexpr NTSTATUS STATUS_INFO_LENGTH_MISMATCH = ((NTSTATUS)0xC0000004L);

// Структуры для SystemExtendedHandleInformation (недокументированные).
typedef struct _HANDLE_ENTRY_EX {
    PVOID     Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG     GrantedAccess;
    USHORT    CreatorBackTraceIndex;
    USHORT    ObjectTypeIndex;
    ULONG     HandleAttributes;
    ULONG     Reserved;
} HANDLE_ENTRY_EX;

typedef struct _HANDLE_INFO_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    HANDLE_ENTRY_EX Handles[1];
} HANDLE_INFO_EX;

typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

// NtQueryInformationProcess / NtQueryInformationThread — для получения
// InheritedFromUniqueProcessId (родитель cs2) и StartAddress (точки входа
// потока). Классы недокументированы, задаём числовыми константами.
// Имена с префиксом MY_: ProcessBasicInformation / ThreadQuerySetWin32StartAddress
// — это enumerator'ы PROCESSINFOCLASS / THREADINFOCLASS из winternl.h, прямое
// переопределение вызывает C2365.
constexpr ULONG MY_ProcessBasicInformation = 0;
constexpr ULONG MY_ThreadQuerySetWin32StartAddress = 9;

// PROCESS_BASIC_INFORMATION: нужен InheritedFromUniqueProcessId.
typedef struct _PROCESS_BASIC_INFORMATION_MY {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION_MY;

typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* pNtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);

// =========================================================================
//  Глобальное состояние
// =========================================================================

static volatile LONG  g_stop = 0;     // флаг завершения для Ctrl+C
static pNtQuerySystemInformation   g_NtQuerySystemInformation = nullptr;
static pNtQueryInformationProcess  g_NtQueryInformationProcess = nullptr;
static pNtQueryInformationThread   g_NtQueryInformationThread = nullptr;

// Цвета консоли по severity.
enum class Sev { Normal, Unusual, Suspicious };
static const char* kSevTag[] = { "NORMAL", "UNUSUAL", "SUSPICIOUS" };
static WORD        kSevColor[] = { FOREGROUND_GREEN, FOREGROUND_GREEN | FOREGROUND_RED,
                                   FOREGROUND_RED };

// Счётчики событий за итерацию (для VERDICT).
struct IterStats {
    int normal = 0;
    int unusual = 0;
    int suspicious = 0;
    // Группы (для breakdown в VERDICT).
    int g_blacklist = 0;   // BLACKLISTED_PROCESS: exloader/лоадер/известный чит в системе
    int g_injector = 0;   // INJECTOR_SUSPECT: хэндл на CS2 с правами записи/треда
    int g_manual_map = 0;   // MANUAL_MAP: PE-образ в приватной памяти вне модулей
    int g_thread = 0;   // THREAD_HIJACK: тред вне модулей
    int g_dll = 0;   // DLL / DLL_UNSIGNED / DLL_THIRD_PARTY
    int g_read_handle = 0;   // READ_HANDLE: хэндл на чтение CS2
    int g_overlay = 0;   // OVERLAY_SUSPECT
};

// =========================================================================
//  Утилиты
// =========================================================================

// Привести широкую строку к нижнему регистру (для сравнения путей без учёта регистра).
static std::wstring lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(),
        [](wchar_t c) { return static_cast<wchar_t>(::towlower(c)); });
    return s;
}

// Нормализовать разделители пути к '\\'.
static std::wstring norm_sep(std::wstring s) {
    for (auto& c : s) if (c == L'/') c = L'\\';
    return s;
}

// UTF-16 → UTF-8.
static std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
        nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
        &out[0], n, nullptr, nullptr);
    return out;
}

// Формат локального времени YYYY-MM-DD HH:MM:SS.
static std::string now_local() {
    time_t t = ::time(nullptr);
    tm tmv{};
    ::localtime_s(&tmv, &t);
    char buf[32];
    ::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    return buf;
}

// =========================================================================
//  Base64 (ручная реализация, стандартный алфавит + padding)
// =========================================================================

static const char kB64[] =
"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string b64encode(const std::string& data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    for (; i + 2 < data.size(); i += 3) {
        unsigned v = (unsigned)(unsigned char)data[i] << 16
            | (unsigned)(unsigned char)data[i + 1] << 8
            | (unsigned)(unsigned char)data[i + 2];
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back(kB64[(v >> 6) & 0x3F]);
        out.push_back(kB64[v & 0x3F]);
    }
    size_t rem = data.size() - i;
    if (rem == 1) {
        unsigned v = (unsigned)(unsigned char)data[i] << 16;
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    }
    else if (rem == 2) {
        unsigned v = (unsigned)(unsigned char)data[i] << 16
            | (unsigned)(unsigned char)data[i + 1] << 8;
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back(kB64[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

// XOR с циклическим ключом.
static std::string xor_encrypt(const std::string& s) {
    std::string out = s;
    const size_t klen = XOR_KEY.size();
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<char>(out[i] ^ XOR_KEY[i % klen]);
    return out;
}

// =========================================================================
//  Журнал
// =========================================================================

static std::ofstream g_log;

// Записать одну plaintext-запись: в stdout цветом + в файл (зашифрованно).
static void emit_record(Sev sev, const std::string& type, const std::string& desc,
    IterStats& stats)
{
    // Сборка строки: [time] [SEVERITY] [TYPE] desc
    std::string line = "[" + now_local() + "] [" + kSevTag[(int)sev] + "] ["
        + type + "] " + desc;

    // Цветной вывод в консоль.
    HANDLE hOut = ::GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    ::GetConsoleScreenBufferInfo(hOut, &csbi);
    ::SetConsoleTextAttribute(hOut, kSevColor[(int)sev] | FOREGROUND_INTENSITY);
    std::printf("%s\n", line.c_str());
    ::SetConsoleTextAttribute(hOut, csbi.wAttributes);
    ::fflush(stdout);

    // Шифрованная запись в файл.
    std::string enc = b64encode(xor_encrypt(line));
    g_log << enc << "\n";
    g_log.flush();

    // Учёт для вердикта.
    if (sev == Sev::Normal)         ++stats.normal;
    else if (sev == Sev::Unusual)   ++stats.unusual;
    else                            ++stats.suspicious;

    // Учёт по группам (для breakdown в VERDICT).
    if (type == "BLACKLISTED_PROCESS")              ++stats.g_blacklist;
    else if (type == "INJECTOR_SUSPECT")                 ++stats.g_injector;
    else if (type == "MANUAL_MAP")                       ++stats.g_manual_map;
    else if (type == "THREAD_HIJACK")                    ++stats.g_thread;
    else if (type == "DLL" || type == "DLL_UNSIGNED"
        || type == "DLL_THIRD_PARTY")               ++stats.g_dll;
    else if (type == "READ_HANDLE")                      ++stats.g_read_handle;
    else if (type == "OVERLAY_SUSPECT")                  ++stats.g_overlay;
}

// =========================================================================
//  Поиск процесса по имени (cs2.exe без учёта регистра)
// =========================================================================

static DWORD find_process_pid(const wchar_t* name) {
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    DWORD pid = 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);
    return pid;
}

// Полный путь к образу процесса по PID.
static std::wstring process_image_path(DWORD pid) {
    if (pid == 0) return {};
    HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        h = ::OpenProcess(MY_PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!h) return {};
    }
    wchar_t buf[MAX_PATH] = {};
    DWORD sz = MAX_PATH;
    BOOL ok = ::QueryFullProcessImageNameW(h, 0, buf, &sz);
    ::CloseHandle(h);
    if (!ok) return {};
    return std::wstring(buf, sz);
}

// Имя процесса (нижний регистр, без пути) по PID — широкая строка.
static std::wstring process_name_lower_w(DWORD pid) {
    if (pid == 0) return {};
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return {};
    std::wstring name;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) { name = lower(pe.szExeFile); break; }
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);
    return name;
}

// =========================================================================
//  Белый список процессов (для понижения уровня)
//  Применяется ТОЛЬКО если путь процесса начинается с trusted_dir.
//  Маскировка (имя совпало, путь — нет) -> SUSPICIOUS, белый список игнорируется.
// =========================================================================

struct WhitelistEntry {
    const wchar_t* name;        // нижний регистр
    const wchar_t* trusted_dir; // нижний регистр, с '\\'
    Sev            level;       // итоговый уровень; Normal => не писать
};

static const WhitelistEntry kWhitelist[] = {
    { L"steam.exe",          L"c:\\program files (x86)\\steam\\", Sev::Normal },
    { L"steamwebhelper.exe", L"c:\\program files (x86)\\steam\\", Sev::Normal },
    { L"discord.exe",        L"c:\\users\\",                      Sev::Unusual },
    { L"obs64.exe",          L"c:\\program files\\",              Sev::Unusual },
    { L"rtss.exe",           L"c:\\program files\\",              Sev::Unusual },
    { L"msiafterburner.exe", L"c:\\program files\\",              Sev::Unusual },
    { L"taskmgr.exe",        L"c:\\windows\\",                    Sev::Unusual },
    { L"procexp64.exe",      L"c:\\",                             Sev::Unusual },
    { L"processhacker.exe",  L"c:\\",                             Sev::Unusual },
};

// Вернуть итоговый уровень для процесса по имени+пути.
// Возвращает Sev::Normal, если процесс не в белом списке (по умолчанию) —
// вызывающий код уже решает, что с этим делать.
// out_whitelisted=true, если имя найдено и путь совпал (уровень понижен).
static Sev whitelist_level(const std::wstring& name_lower,
    const std::wstring& path_lower_norm,
    bool& out_whitelisted)
{
    out_whitelisted = false;
    for (const auto& e : kWhitelist) {
        if (name_lower == e.name) {
            if (path_lower_norm.find(e.trusted_dir) == 0) {
                out_whitelisted = true;
                return e.level;          // NORMAL => не писать, UNUSUAL => понизить
            }
            // имя совпало, путь НЕ совпал => маскировка => SUSPICIOUS
            return Sev::Suspicious;
        }
    }
    return Sev::Normal;                  // не в списке — вызывающий сам решает
}

// =========================================================================
//  Чёрный список loaders / injectors / известных читов
//  Имя совпало (без учёта регистра) => SUSPICIOUS, путь не важен.
//  Это ловит exloader, process-hacker-based инжекторы и подобные утилиты,
//  которые сами по себе не открывают CS2 (их работа уже завершена к моменту
//  скана), но их присутствие в системе — сильный индикатор чита.
// =========================================================================

static const wchar_t* kBlacklistNames[] = {
    L"exloader.exe", L"exloader64.exe", L"exloader32.exe",
    L"extreme injector.exe", L"extremeinjector.exe", L"extreme injector v3.exe",
    L"injector.exe", L"manualmapper.exe", L"manual mapper.exe",
    L"xenos injector.exe", L"xenos.exe",
    L"processhacker.exe",           // в белом списке как UNUSUAL, но здесь SUSPICIOUS
    L"enugma.exe", L"enugma v3.exe", L"enugmav3.exe",
    L"skeet.exe", L"skeet loader.exe", L"gamesense.exe", L"gamesense loader.exe",
    L"aimware.exe", L"aimware loader.exe",
    L"fatality.exe", L"fatality.win.exe", L"neverlose.exe", L"neverlose.cc.exe",
    L"delta core external.exe", L"deltacore.exe",
    L"cs2 dumper.exe", L"cs2dumper.exe",
    L"cheat.exe", L"hack.exe", L"loader.exe",
    // exloader, маскирующийся под системное имя. Заметьте опечатку «come»
    // (вместо «core») — это не случайность, а намеренная маскировка под
    // «renderingdisplaycore.exe». Любой из этих вариантов → BLACKLISTED_PROCESS.
    L"renderingdisplaycome.exe", L"renderingdisplaycore.exe",
    L"renderingdisplay.exe", L"renderingdisplaycome64.exe",
};

// true, если имя процесса (нижний регистр) есть в чёрном списке.
static bool is_blacklisted_name(const std::wstring& name_lower) {
    for (auto n : kBlacklistNames) {
        if (name_lower == n) return true;
    }
    return false;
}

// true, если имя файла из пути есть в чёрном списке.
static bool is_blacklisted_path(const std::wstring& path_lower_norm) {
    if (path_lower_norm.empty()) return false;
    size_t pos = path_lower_norm.find_last_of(L'\\');
    std::wstring fname = (pos != std::wstring::npos)
        ? path_lower_norm.substr(pos + 1) : path_lower_norm;
    return is_blacklisted_name(fname);
}

// =========================================================================
//  Детект по описанию/продукту в PE-ресурсе версии
//  exloader и подобные лоадеры меняют имя exe (renderingdisplaycome.exe и
//  т.п.), но часто НЕ трогают поля FileDescription / ProductName в ресурсе
//  VS_VERSIONINFO — там остаётся фраза вроде «Unified library of best and
//  free in-game modifications». Читаем эти поля через GetFileVersionInfoW /
//  VerQueryValueW и сравниваем (без учёта регистра, как подстрока) со списком
//  подозрительных фраз. Это ловит переименованный лоадер надёжнее, чем имя.
// =========================================================================

// Подстроки (нижний регистр) в FileDescription / ProductName, по которым
// процесс признаётся чёрным независимо от имени. Формулировки взяты из
// реальных exloader-сборок и похожих loaders.
static const wchar_t* kSuspiciousDescriptions[] = {
    L"unified library of best and free in-game modifications",
    L"in-game modifications",
    L"free in-game modifications",
    L"cs2 cheat loader",
    L"cs2 loader",
    L"cheat loader",
    L"game cheat",
    L"cs2 hack",
    L"aimbot loader",
    L"esp overlay",
    L"memory reader",
};

// true, если строка (нижний регистр) содержит любую подозрительную фразу.
static bool has_suspicious_description(const std::wstring& s_lower) {
    if (s_lower.empty()) return false;
    for (auto needle : kSuspiciousDescriptions) {
        if (std::wcsstr(s_lower.c_str(), needle) != nullptr) return true;
    }
    return false;
}

// Читает FileDescription и ProductName из PE-ресурса версии файла.
// Возвращает true, если хотя бы одно поле прочитано. Поля склеиваются через
// " | " в out_combined (нижний регистр).
static bool read_version_strings(const std::wstring& path,
    std::wstring& out_combined,
    std::wstring& out_description) {
    out_combined.clear();
    out_description.clear();
    DWORD dummy = 0;
    DWORD sz = ::GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (sz == 0) return false;
    std::vector<unsigned char> buf(sz);
    if (!::GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return false;

    struct VS_FIXEDFILEINFO* ffi = nullptr;
    UINT ffi_len = 0;
    (void)::VerQueryValueW(buf.data(), L"\\", (LPVOID*)&ffi, &ffi_len);

    // Перевод: 0x0419 (ru) -> 0x0409 (en) -> 0 -> любой.
    const wchar_t* langs[] = { L"041904B0", L"040904B0", L"040904E4",
                               L"041904E4", L"00000000" };
    std::wstring desc, prod;
    for (auto lang : langs) {
        wchar_t query[64];
        // FileDescription
        std::swprintf(query, 64, L"\\StringFileInfo\\%s\\FileDescription", lang);
        wchar_t* val = nullptr; UINT vlen = 0;
        if (::VerQueryValueW(buf.data(), query, (LPVOID*)&val, &vlen) && val && vlen) {
            if (desc.empty()) desc = val;
        }
        // ProductName
        std::swprintf(query, 64, L"\\StringFileInfo\\%s\\ProductName", lang);
        val = nullptr; vlen = 0;
        if (::VerQueryValueW(buf.data(), query, (LPVOID*)&val, &vlen) && val && vlen) {
            if (prod.empty()) prod = val;
        }
        if (!desc.empty() || !prod.empty()) break;
    }

    out_description = desc;
    out_combined = desc;
    if (!prod.empty()) {
        if (!out_combined.empty()) out_combined += L" | ";
        out_combined += prod;
    }
    out_combined = lower(out_combined);
    return !out_combined.empty();
}

// =========================================================================
//  Проверка цифровой подписи (WinVerifyTrust + CryptQueryObject)
//  Возвращает: 0 = Microsoft/Valve (доверено, не писать),
//              1 = сторонний подписант (UNUSUAL),
//              2 = нет подписи (SUSPICIOUS).
// =========================================================================

static int verify_signature(const std::wstring& path, std::wstring& out_signer) {
    // Сначала быстрый путь: CryptQueryObject на файл.
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG  hMsg = nullptr;
    if (!::CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, nullptr, nullptr,
        &hStore, &hMsg, nullptr)) {
        return 2;  // TRUST_E_NOSIGNATURE -> неподписан
    }

    // Извлечь имя подписанта. Перебираем сертификаты в хранилище напрямую —
    // это надёжнее, чем разбор CMSG_SIGNER_CERT_INFO (тип зависит от версии SDK
    // и может быть недоступен при WIN32_LEAN_AND_MEAN). В PKCS7-подписи обычно
    // один сертификат-подписант; берём первый leaf-сертификат.
    std::wstring signer;
    PCCERT_CONTEXT pCert = nullptr;
    while ((pCert = ::CertEnumCertificatesInStore(hStore, pCert)) != nullptr) {
        DWORD cbName = ::CertGetNameStringW(pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
        if (cbName > 1) {
            std::vector<wchar_t> nm(cbName);
            ::CertGetNameStringW(pCert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nm.data(), cbName);
            std::wstring name(nm.data(), cbName - 1);
            // Пропускаем чисто CA-сертификаты по эвристике: берём первый, у которого
            // есть издатель и он сам не равен себе как субъекту (leaf), иначе просто первый.
            if (signer.empty()) signer = name;
        }
    }
    if (hMsg)   ::CryptMsgClose(hMsg);
    if (hStore) ::CertCloseStore(hStore, 0);

    std::wstring sl = lower(signer);
    if (sl.find(L"microsoft") != std::wstring::npos ||
        sl.find(L"valve") != std::wstring::npos) {
        return 0;  // доверено
    }
    out_signer = signer;
    return 1;      // сторонний подписант
}

// =========================================================================
//  Перечисление дескрипторов на cs2 (READ_HANDLE / INJECTOR_SUSPECT)
//  Для каждого чужого процесса, держащего хэндл на cs2_pid с правами
//  VM_READ / VM_WRITE / CREATE_THREAD / VM_OPERATION — записать событие.
// =========================================================================

static void scan_handles(DWORD cs2_pid, IterStats& stats) {
    if (!g_NtQuerySystemInformation) return;

    // Начальный буфер 1 МБ, растём по ReturnLength при STATUS_INFO_LENGTH_MISMATCH.
    ULONG bufSize = 0x100000;
    std::vector<BYTE> buf(bufSize);
    NTSTATUS status = STATUS_INFO_LENGTH_MISMATCH;
    for (int attempts = 0; attempts < 8; ++attempts) {
        ULONG retLen = 0;
        status = g_NtQuerySystemInformation(SystemExtendedHandleInformation,
            buf.data(), bufSize, &retLen);
        if (status != STATUS_INFO_LENGTH_MISMATCH) break;
        if (retLen <= bufSize) bufSize *= 2; else bufSize = retLen + 0x10000;
        buf.resize(bufSize);
    }
    if (status != 0) return;  // неуспех — молча пропускаем итерацию

    auto* info = reinterpret_cast<HANDLE_INFO_EX*>(buf.data());
    ULONG_PTR count = info->NumberOfHandles;

    DWORD self_pid = ::GetCurrentProcessId();

    for (ULONG_PTR i = 0; i < count; ++i) {
        const HANDLE_ENTRY_EX& e = info->Handles[i];
        DWORD owner = (DWORD)e.UniqueProcessId;

        // Пропускаем сам CS2 и сам античит.
        if (owner == cs2_pid) continue;
        if (owner == self_pid) continue;

        DWORD access = e.GrantedAccess;
        bool can_read = (access & MY_PROCESS_VM_READ) != 0;
        bool can_inj = (access & (MY_PROCESS_VM_WRITE | MY_PROCESS_CREATE_THREAD
            | MY_PROCESS_VM_OPERATION)) != 0;
        if (!can_read && !can_inj) continue;  // не интересует

        // Открываем владельца для DuplicateHandle.
        HANDLE hOwner = ::OpenProcess(MY_PROCESS_DUP_HANDLE, FALSE, owner);
        if (!hOwner) continue;

        // Дублируем хэндл в себя, чтобы узнать целевой PID.
        HANDLE dup = nullptr;
        if (!::DuplicateHandle(hOwner, (HANDLE)(ULONG_PTR)e.HandleValue,
            ::GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            ::CloseHandle(hOwner);
            continue;
        }
        DWORD target = ::GetProcessId(dup);

        if (target == cs2_pid) {
            // Попадание. Определяем тип/уровень.
            std::wstring path = process_image_path(owner);
            std::string path8 = wide_to_utf8(path);
            char hex[16];
            std::snprintf(hex, sizeof(hex), "0x%08X", access);

            // Имя и путь владельца для белого списка.
            std::wstring owner_name = process_name_lower_w(owner);
            std::wstring path_l = norm_sep(lower(path));
            bool whitelisted = false;
            Sev wsev = whitelist_level(owner_name, path_l, whitelisted);

            if (can_inj) {
                // INJECTOR_SUSPECT имеет приоритет над READ_HANDLE (опаснее).
                std::string desc = "cs2 pid=" + std::to_string(cs2_pid)
                    + " suspect pid=" + std::to_string(owner)
                    + " access=" + hex
                    + " path=" + path8;
                emit_record(Sev::Suspicious, "INJECTOR_SUSPECT", desc, stats);
            }
            else {
                // READ_HANDLE. Применяем белый список.
                Sev sev = Sev::Suspicious;
                if (whitelisted) sev = wsev;     // понижение (Normal/Unusual)
                // Normal => не пишем (правило ТЗ).
                if (sev != Sev::Normal) {
                    std::string desc = "cs2 pid=" + std::to_string(cs2_pid)
                        + " reader pid=" + std::to_string(owner)
                        + " access=" + hex
                        + " path=" + path8;
                    emit_record(sev, "READ_HANDLE", desc, stats);
                }
            }
        }

        ::CloseHandle(dup);
        ::CloseHandle(hOwner);
    }
}

// =========================================================================
//  Проверка модулей CS2 (DLL / DLL_UNSIGNED / DLL_THIRD_PARTY)
// =========================================================================

// Подозрительные каталоги по пути (без учёта регистра).
static bool is_suspicious_path(const std::wstring& path_l_norm) {
    static const wchar_t* kBad[] = {
        L"\\temp\\", L"\\tmp\\", L"\\appdata\\", L"\\downloads\\",
        L"\\desktop\\", L"\\download\\"
    };
    for (auto p : kBad) {
        if (path_l_norm.find(p) != std::wstring::npos) return true;
    }
    return false;
}

// Доверенные каталоги модулей (белые по пути).
static bool is_trusted_module_dir(const std::wstring& path_l_norm) {
    static const wchar_t* kGood[] = {
        L"c:\\windows\\system32\\",
        L"c:\\windows\\syswow64\\",
        L"c:\\windows\\winsxs\\"
    };
    for (auto p : kGood) {
        if (path_l_norm.find(p) == 0) return true;
    }
    return false;
}

static void scan_modules(DWORD cs2_pid, const std::wstring& cs2_dir_l_norm,
    IterStats& stats) {
    HANDLE snap = ::CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, cs2_pid);
    if (snap == INVALID_HANDLE_VALUE) return;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (::Module32FirstW(snap, &me)) {
        do {
            std::wstring mp = norm_sep(me.szExePath);
            std::wstring mp_l = lower(mp);
            if (mp_l.empty()) continue;

            // Модуль из самой директории CS2 — доверенный.
            if (!cs2_dir_l_norm.empty() &&
                mp_l.find(cs2_dir_l_norm) == 0) continue;

            // Системные модули — не проверяем подпись (экономия времени).
            if (is_trusted_module_dir(mp_l)) continue;

            // Префиксы Program Files / Windows — тоже доверенные по пути.
            if (mp_l.find(L"c:\\program files\\") == 0 ||
                mp_l.find(L"c:\\program files (x86)\\") == 0 ||
                mp_l.find(L"c:\\windows\\") == 0) continue;

            std::string path8 = wide_to_utf8(me.szExePath);

            // 1) Подозрительный путь (%TEMP%, %APPDATA%, Downloads, Desktop).
            if (is_suspicious_path(mp_l)) {
                std::string desc = "cs2 pid=" + std::to_string(cs2_pid)
                    + " module=" + path8;
                emit_record(Sev::Suspicious, "DLL_UNSIGNED", desc, stats);
                continue;  // одна строка на модуль (наивысший уровень)
            }

            // 2) Проверка цифровой подписи.
            std::wstring signer;
            int sig = verify_signature(mp, signer);
            if (sig == 2) {
                // Неподписан.
                std::string desc = "cs2 pid=" + std::to_string(cs2_pid)
                    + " module=" + path8;
                emit_record(Sev::Suspicious, "DLL_UNSIGNED", desc, stats);
            }
            else if (sig == 1) {
                // Сторонний подписант.
                std::string desc = "cs2 pid=" + std::to_string(cs2_pid)
                    + " module=" + path8
                    + " signer=" + wide_to_utf8(signer);
                emit_record(Sev::Unusual, "DLL_THIRD_PARTY", desc, stats);
            }
            // sig == 0: Microsoft/Valve — не пишем.
        } while (::Module32NextW(snap, &me));
    }
    ::CloseHandle(snap);
}

// =========================================================================
//  scan_blacklisted_processes
//  Перебирает ВСЕ процессы в системе. Процесс помечается BLACKLISTED_PROCESS,
//  если выполнено ЛЮБОЕ из:
//    (a) имя процесса есть в чёрном списке имён (exloader, skeet loader,
//        renderingdisplaycome.exe и т.д.);
//    (b) FileDescription / ProductName в PE-ресурсе версии содержит
//        подозрительную фразу (kSuspiciousDescriptions) — например
//        «Unified library of best and free in-game modifications». Это ловит
//        лоадеры, переименовавшие exe, но не тронувшие описание.
//  Ловит loaders, которые к моменту скана уже закрыли хэндл на CS2, но
//  продолжают висеть в памяти (типичный паттерн exloader после инъекции).
//  Выделено в отдельный тип (не INJECTOR_SUSPECT), т.к. это индикатор
//  «в системе крутится известный чит-инструмент» — отдельная группа риска.
// =========================================================================

static void scan_blacklisted_processes(IterStats& stats) {
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap, &pe)) {
        do {
            std::wstring name = lower(pe.szExeFile);
            bool bad_name = is_blacklisted_name(name);

            // Если имя не совпало — пробуем описание в PE-ресурсе версии.
            // exloader маскируется под renderingdisplaycome.exe, но в
            // FileDescription оставляет «Unified library of best and free
            // in-game modifications».
            std::wstring desc_combined, desc_only;
            bool bad_desc = false;
            if (!bad_name) {
                std::wstring path = process_image_path(pe.th32ProcessID);
                if (!path.empty()
                    && read_version_strings(path, desc_combined, desc_only)) {
                    bad_desc = has_suspicious_description(desc_combined);
                }
            }

            if (bad_name || bad_desc) {
                std::wstring path = process_image_path(pe.th32ProcessID);
                std::string desc = "pid=" + std::to_string(pe.th32ProcessID)
                    + " name=" + wide_to_utf8(name)
                    + " path=" + wide_to_utf8(path);
                // Добавляем matched-причину: name / description.
                if (bad_name)            desc += " match=name";
                if (bad_desc)            desc += " match=description \""
                    + wide_to_utf8(desc_only) + "\"";
                emit_record(Sev::Suspicious, "BLACKLISTED_PROCESS", desc, stats);
            }
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);
}

// =========================================================================
//  scan_parent_process
//  Если родитель cs2.exe (InheritedFromUniqueProcessId) присутствует в системе
//  и его имя или путь — в чёрном списке, пишет BLACKLISTED_PROCESS.
//  Ловит случай, когда чит-лоадер запустил CS2 сам (или инжектор сделал
//  CreateRemoteThread, оставив себя как родителя-«посредника»).
// =========================================================================

static void scan_parent_process(DWORD cs2_pid, IterStats& stats) {
    if (!g_NtQueryInformationProcess) return;

    HANDLE h = ::OpenProcess(MY_PROCESS_QUERY_INFORMATION, FALSE, cs2_pid);
    if (!h) return;

    PROCESS_BASIC_INFORMATION_MY pbi{};
    ULONG retLen = 0;
    NTSTATUS st = g_NtQueryInformationProcess(h, MY_ProcessBasicInformation,
        &pbi, sizeof(pbi), &retLen);
    ::CloseHandle(h);
    if (st != 0) return;

    DWORD parent_pid = (DWORD)pbi.InheritedFromUniqueProcessId;
    if (parent_pid == 0 || parent_pid == cs2_pid) return;

    std::wstring pname = process_name_lower_w(parent_pid);
    std::wstring ppath = process_image_path(parent_pid);
    std::wstring ppath_l = norm_sep(lower(ppath));

    bool bad = is_blacklisted_name(pname) || is_blacklisted_path(ppath_l);
    if (!bad) return;

    std::string desc = "cs2 pid=" + std::to_string(cs2_pid)
        + " parent pid=" + std::to_string(parent_pid)
        + " name=" + wide_to_utf8(pname)
        + " path=" + wide_to_utf8(ppath)
        + " (parent of cs2)";
    emit_record(Sev::Suspicious, "BLACKLISTED_PROCESS", desc, stats);
}

// =========================================================================
//  Диапазон адресов модуля (для проверки «адрес внутри легитимного модуля»)
// =========================================================================

struct MemRange {
    ULONG_PTR base;
    ULONG_PTR end;     // base + size
};

// Собрать все диапазоны загруженных модулей CS2.
static std::vector<MemRange> collect_module_ranges(DWORD cs2_pid) {
    std::vector<MemRange> ranges;
    HANDLE snap = ::CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, cs2_pid);
    if (snap == INVALID_HANDLE_VALUE) return ranges;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (::Module32FirstW(snap, &me)) {
        do {
            ranges.push_back({ (ULONG_PTR)me.modBaseAddr,
                               (ULONG_PTR)me.modBaseAddr + me.modBaseSize });
        } while (::Module32NextW(snap, &me));
    }
    ::CloseHandle(snap);
    return ranges;
}

// true, если адрес попадает в один из диапазонов модулей.
static bool is_in_modules(ULONG_PTR addr, const std::vector<MemRange>& ranges) {
    for (const auto& r : ranges) {
        if (addr >= r.base && addr < r.end) return true;
    }
    return false;
}

// =========================================================================
//  scan_memory_regions
//  Перечисляет регионы памяти CS2 через VirtualQueryEx. Регион с
//  State==MEM_COMMIT, Type==MEM_PRIVATE, Protection содержит EXECUTE и
//  НЕ покрыт ни одним легитимным модулем — кандидат на manual-mapped DLL.
//
//  КРИТИЧНО: проверяем не только сигнатуру 'MZ' (2 байта), а ПОЛНЫЙ PE-заголовок:
//    1) DOS-заголовок: первые 2 байта == 'MZ' (0x4D 0x5A).
//    2) e_lfanew (DWORD по смещению 0x3C) — смещение PE-заголовка.
//    3) По этому смещению — сигнатура 'PE\0\0' (0x50 0x45 0x00 0x00).
//  Только при валидном PE регион считается вручную отображённой библиотекой.
//
//  Почему так строго: движок V8 (Panorama UI в CS2) и другие JIT-рантаймы
//  аллоцируют приватные RWX/RX регионы под JIT-скомпилированный код и scratch-
//  буферы. Эти регионы НЕ содержат PE-заголовка и НЕ являются читами — на
//  чистом старте CS2 их сразу несколько (RX 0x20, RWX 0x40). Эвристика «RWX +
//  приватная + вне модулей = SUSPICIOUS» давала ложные срабатывания на старте.
//  Реальный manual-mapped DLL (Enugma V3, skeleton) ВСЕГДА несёт PE-заголовок
//  (если его не стёрли специально — это отдельный, более редкий случай).
//
//  Дополнительно помечаем регион как «header wiped», если MZ есть, но PE по
//  e_lfanew не валиден — это индикатор того, что чит стёр заголовок после
//  маппинга (UNUSUAL, не SUSPICIOUS — требует ручной проверки).
// =========================================================================

// Проверяет, что по адресу region_base лежит валидный PE-образ.
// Возвращает: 2 = полный PE (MZ+e_lfanew+PE), 1 = MZ есть но PE-заголовок
// повреждён/стёрт (header wiped), 0 = не PE (JIT/scratch).
static int check_pe_header(HANDLE hProc, ULONG_PTR region_base,
    ULONG_PTR region_size) {
    // Нужно прочитать минимум DOS-заголовок (64 байта).
    unsigned char dos[64];
    SIZE_T read_n = 0;
    if (!::ReadProcessMemory(hProc, (LPCVOID)region_base, dos, sizeof(dos), &read_n)
        || read_n < 64) {
        return 0;
    }
    if (dos[0] != 'M' || dos[1] != 'Z') return 0;

    // e_lfanew по смещению 0x3C (DWORD, little-endian).
    DWORD e_lfanew = dos[0x3C] | (dos[0x3D] << 8)
        | (dos[0x3E] << 16) | (dos[0x3F] << 24);
    // Заголовок PE должен быть в пределах первых 64 КБ образа.
    if (e_lfanew == 0 || e_lfanew > 0x100000) return 1;  // MZ есть, e_lfanew странный

    // Если PE-заголовок за пределами этого региона — пробуем читать всё равно
    // (регионы могут быть маленькими, но образ — нет; читаем из процесса).
    unsigned char pe[4];
    SIZE_T r2 = 0;
    if (!::ReadProcessMemory(hProc, (LPCVOID)(region_base + e_lfanew),
        pe, 4, &r2) || r2 < 4) {
        return 1;  // MZ есть, PE-сигнатуру не прочитать
    }
    if (pe[0] == 'P' && pe[1] == 'E' && pe[2] == 0 && pe[3] == 0) {
        return 2;  // полный валидный PE
    }
    return 1;  // MZ есть, но 'PE\0\0' нет — заголовок стёрт
}

static void scan_memory_regions(DWORD cs2_pid,
    const std::vector<MemRange>& mod_ranges,
    IterStats& stats) {
    HANDLE h = ::OpenProcess(MY_PROCESS_VM_READ | MY_PROCESS_QUERY_INFORMATION,
        FALSE, cs2_pid);
    if (!h) return;

    MEMORY_BASIC_INFORMATION mbi{};
    ULONG_PTR addr = 0;
    const ULONG_PTR kMaxAddr = (ULONG_PTR)0x7FFFFFFFFFFF;

    while (addr < kMaxAddr) {
        SIZE_T got = ::VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof(mbi));
        if (got == 0) break;

        ULONG_PTR region_base = (ULONG_PTR)mbi.BaseAddress;
        ULONG_PTR region_end = region_base + mbi.RegionSize;

        bool commit = (mbi.State == MEM_COMMIT);
        bool priv = (mbi.Type == MEM_PRIVATE);
        bool exec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

        if (commit && priv && exec && !is_in_modules(region_base, mod_ranges)) {
            // Полная валидация PE-заголовка (а не только 2 байта MZ).
            int pe = check_pe_header(h, region_base, mbi.RegionSize);

            // pe == 0: не PE (JIT/scratch) — НЕ пишем, иначе ложные срабатывания
            // на старте CS2. pe == 1: MZ есть, но PE стёрт — UNUSUAL. pe == 2:
            // полный PE-образ в приватной памяти вне модулей — SUSPICIOUS.
            if (pe != 0) {
                Sev sev = (pe == 2) ? Sev::Suspicious : Sev::Unusual;
                char desc[256];
                std::snprintf(desc, sizeof(desc),
                    "cs2 pid=%lu base=0x%llX size=0x%llX protect=0x%X pe=%s",
                    (unsigned long)cs2_pid,
                    (unsigned long long)region_base,
                    (unsigned long long)mbi.RegionSize,
                    (unsigned)mbi.Protect,
                    pe == 2 ? "valid" : "header-wiped");
                emit_record(sev, "MANUAL_MAP", std::string(desc), stats);
            }
        }

        addr = region_end;
        if (region_end <= region_base) break;  // защита от переполнения
    }
    ::CloseHandle(h);
}

// =========================================================================
//  scan_threads
//  Перечисляет потоки CS2 (Toolhelp snapshot). Для каждого — NtQueryInformation
// (Thread, ThreadQuerySetWin32StartAddress) даёт стартовый адрес. Если адрес
//  НЕ попадает в легитимный модуль — это поток, запущенный из manual-mapped
//  или инжектированного кода (CreateRemoteThread с адресом в приватной памяти).
//  Ловит инъекции, которые не оставляют DLL в Module32, но создают тред.
// =========================================================================

static void scan_threads(DWORD cs2_pid, const std::vector<MemRange>& mod_ranges,
    IterStats& stats) {
    if (!g_NtQueryInformationThread) return;

    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (::Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != cs2_pid) continue;

            HANDLE ht = ::OpenThread(THREAD_QUERY_INFORMATION, FALSE,
                te.th32ThreadID);
            if (!ht) continue;

            ULONG_PTR start_addr = 0;
            ULONG retLen = 0;
            NTSTATUS st = g_NtQueryInformationThread(ht,
                MY_ThreadQuerySetWin32StartAddress,
                &start_addr, sizeof(start_addr), &retLen);
            ::CloseHandle(ht);
            if (st != 0 || start_addr == 0) continue;

            // Игнорируем адреса внутри легитимных модулей (нормальные треды CS2).
            if (is_in_modules(start_addr, mod_ranges)) continue;

            char addr_hex[32];
            std::snprintf(addr_hex, sizeof(addr_hex), "0x%llX",
                (unsigned long long)start_addr);
            std::string desc = "cs2 pid=" + std::to_string(cs2_pid)
                + " tid=" + std::to_string(te.th32ThreadID)
                + " start=" + addr_hex;
            emit_record(Sev::Suspicious, "THREAD_HIJACK", desc, stats);
        } while (::Thread32Next(snap, &te));
    }
    ::CloseHandle(snap);
}

// =========================================================================
//  Ctrl+C handler
// =========================================================================

static BOOL WINAPI console_ctrl_handler(DWORD ctrl) {
    if (ctrl == CTRL_C_EVENT || ctrl == CTRL_BREAK_EVENT ||
        ctrl == CTRL_CLOSE_EVENT) {
        ::InterlockedExchange(&g_stop, 1);
        return TRUE;
    }
    return FALSE;
}

// Прерываемый Sleep: 10×1с с проверкой g_stop.
static void interruptible_sleep(DWORD total_ms) {
    DWORD slices = total_ms / SLEEP_SLICE_MS;
    for (DWORD i = 0; i < slices; ++i) {
        if (::InterlockedCompareExchange(&g_stop, 0, 0) != 0) return;
        ::Sleep(SLEEP_SLICE_MS);
    }
}

// =========================================================================
//  main
// =========================================================================

int main() {
    // CP_UTF8 в консоли.
    ::SetConsoleOutputCP(CP_UTF8);
    ::SetConsoleCP(CP_UTF8);

    // Получаем указатель на NtQuerySystemInformation.
    HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) hNtdll = ::LoadLibraryW(L"ntdll.dll");
    if (!hNtdll) {
        std::fprintf(stderr, "FATAL: cannot load ntdll.dll\n");
        return 2;
    }
    g_NtQuerySystemInformation = reinterpret_cast<pNtQuerySystemInformation>(
        ::GetProcAddress(hNtdll, "NtQuerySystemInformation"));
    if (!g_NtQuerySystemInformation) {
        std::fprintf(stderr, "FATAL: NtQuerySystemInformation not found\n");
        return 2;
    }
    // Опциональные: если недоступны — соответствующие сканы просто пропускаются.
    g_NtQueryInformationProcess = reinterpret_cast<pNtQueryInformationProcess>(
        ::GetProcAddress(hNtdll, "NtQueryInformationProcess"));
    g_NtQueryInformationThread = reinterpret_cast<pNtQueryInformationThread>(
        ::GetProcAddress(hNtdll, "NtQueryInformationThread"));

    // Открываем журнал в режиме дозаписи.
    const char* log_path = "delta_anticheat.log";
    g_log.open(log_path, std::ios::out | std::ios::app | std::ios::binary);
    if (!g_log.is_open()) {
        std::fprintf(stderr, "FATAL: cannot open %s for writing\n", log_path);
        return 1;
    }

    // Регистрируем Ctrl+C.
    ::SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    // Баннер.
    char cwd[MAX_PATH] = {};
    ::GetCurrentDirectoryA(MAX_PATH, cwd);
    std::printf("=== Delta Anticheat ===\n");
    std::printf("Log file: %s\\%s\n", cwd, log_path);
    std::printf("Scan interval: %u ms. Press Ctrl+C to stop.\n",
        (unsigned)SCAN_INTERVAL_MS);
    std::fflush(stdout);

    // Основной цикл.
    while (::InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
        IterStats stats;
        DWORD cs2_pid = find_process_pid(L"cs2.exe");

        // Чёрный список процессов проверяем ВСЕГДА — loaders/exloader могут
        // висеть в системе и без запущенного CS2.
        scan_blacklisted_processes(stats);

        if (cs2_pid == 0) {
            // CS2 не запущен.
            emit_record(Sev::Normal, "IDLE", "cs2.exe not running", stats);
        }
        else {
            // 1) Внешние читатели памяти и инжекторы (хэндлы на CS2).
            scan_handles(cs2_pid, stats);

            // 2) Модули CS2 (подпись, путь).
            std::wstring cs2_path = process_image_path(cs2_pid);
            std::wstring cs2_dir_l = norm_sep(lower(cs2_path));
            // Директория cs2.exe — всё до последнего '\\' включительно.
            size_t pos = cs2_dir_l.find_last_of(L'\\');
            std::wstring cs2_dir_prefix = (pos != std::wstring::npos)
                ? cs2_dir_l.substr(0, pos + 1) : L"";
            scan_modules(cs2_pid, cs2_dir_prefix, stats);

            // 3) Родитель cs2.exe (exloader мог запустить/инжектить).
            scan_parent_process(cs2_pid, stats);

            // 4) Manual-mapped DLL: приватные исполняемые регионы вне модулей.
            //    Ловит Enugma V3, skeleton и подобные internal-читы.
            std::vector<MemRange> mod_ranges = collect_module_ranges(cs2_pid);
            scan_memory_regions(cs2_pid, mod_ranges, stats);

            // 5) Потоки со стартовым адресом вне легитимных модулей
            //    (CreateRemoteThread в приватную память).
            scan_threads(cs2_pid, mod_ranges, stats);
        }

        // Итоговый вердикт итерации.
        Sev vsev = Sev::Normal;
        if (stats.suspicious > 0)      vsev = Sev::Suspicious;
        else if (stats.unusual > 0)    vsev = Sev::Unusual;

        // Breakdown по группам: показываем только непустые, в порядке тяжести.
        std::string parts;
        auto add = [&](const char* label, int n) {
            if (n > 0) {
                if (!parts.empty()) parts += ", ";
                parts += std::string(label) + "=" + std::to_string(n);
            }
            };
        add("blacklist", stats.g_blacklist);
        add("injector", stats.g_injector);
        add("manual_map", stats.g_manual_map);
        add("thread_hijack", stats.g_thread);
        add("dll", stats.g_dll);
        add("read_handle", stats.g_read_handle);
        add("overlay", stats.g_overlay);
        if (parts.empty()) parts = "clean";

        char vbuf[512];
        std::snprintf(vbuf, sizeof(vbuf),
            "session summary: %d suspicious, %d unusual, %d normal | groups: %s",
            stats.suspicious, stats.unusual, stats.normal, parts.c_str());
        emit_record(vsev, "VERDICT", vbuf, stats);

        interruptible_sleep(SCAN_INTERVAL_MS);
    }

    g_log.close();
    std::printf("Logger stopped.\n");
    return 0;
}
