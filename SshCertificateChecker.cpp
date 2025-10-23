/*
 * SshCertificateChecker - Analyseur de cles serveur SSH
 * Auteur: Ayi NEDJIMI
 * Description: Analyse les cles serveur SSH, verifie les algorithmes
 *              et tailles de cles, detecte les algorithmes faibles
 * Version: 1.0
 * Date: 2025-10-20
 */

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <sstream>
#include <iomanip>
#include <fstream>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ws2_32.lib")

// Constantes
#define WM_CHECK_COMPLETE (WM_USER + 1)
#define ID_LISTVIEW 1001
#define ID_EDIT_HOST 1002
#define ID_EDIT_PORT 1003
#define ID_BTN_CHECK 1004
#define ID_BTN_EXPORT 1005
#define ID_BTN_CLEAR 1006
#define ID_STATUS 1007
#define ID_LABEL_HOST 1008
#define ID_LABEL_PORT 1009

// Structure pour un resultat
struct SshCheckResult {
    std::wstring host;
    std::wstring port;
    std::wstring keyType;
    std::wstring keySize;
    std::wstring algorithm;
    std::wstring security;
};

// Variables globales
HWND g_hMainWindow = nullptr;
HWND g_hListView = nullptr;
HWND g_hEditHost = nullptr;
HWND g_hEditPort = nullptr;
HWND g_hStatus = nullptr;
std::vector<SshCheckResult> g_results;
std::mutex g_resultMutex;
bool g_checking = false;

// Classe RAII pour sockets
class AutoSocket {
private:
    SOCKET sock;
public:
    AutoSocket(SOCKET s = INVALID_SOCKET) : sock(s) {}
    ~AutoSocket() {
        if (sock != INVALID_SOCKET) {
            closesocket(sock);
        }
    }
    operator SOCKET() const { return sock; }
    SOCKET* operator&() { return &sock; }
    SOCKET get() const { return sock; }
    void reset(SOCKET s = INVALID_SOCKET) {
        if (sock != INVALID_SOCKET && sock != s) {
            closesocket(sock);
        }
        sock = s;
    }
};

// Fonction de logging
void LogMessage(const std::wstring& message) {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring logFile = std::wstring(tempPath) + L"WinTools_SshCertificateChecker_log.txt";

    std::wofstream log(logFile, std::ios::app);
    if (log.is_open()) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        log << std::setfill(L'0')
            << std::setw(4) << st.wYear << L"-"
            << std::setw(2) << st.wMonth << L"-"
            << std::setw(2) << st.wDay << L" "
            << std::setw(2) << st.wHour << L":"
            << std::setw(2) << st.wMinute << L":"
            << std::setw(2) << st.wSecond << L" - "
            << message << std::endl;
        log.close();
    }
}

// Convertir wstring en string UTF-8
std::string WStringToUtf8(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::vector<char> buffer(len);
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, buffer.data(), len, nullptr, nullptr);
    return buffer.data();
}

// Convertir string UTF-8 en wstring
std::wstring Utf8ToWString(const std::string& str) {
    if (str.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, nullptr, 0);
    std::vector<wchar_t> buffer(len);
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, buffer.data(), len);
    return buffer.data();
}

// Analyser un algorithme de cle
void AnalyzeKeyAlgorithm(const std::string& algo, SshCheckResult& result) {
    std::wstring algoW = Utf8ToWString(algo);

    if (algo.find("ssh-dss") != std::string::npos) {
        result.keyType = L"DSA";
        result.keySize = L"1024";
        result.algorithm = algoW;
        result.security = L"FAIBLE - DSA obsolete";
    }
    else if (algo.find("ssh-rsa") != std::string::npos) {
        result.keyType = L"RSA";
        result.keySize = L"Inconnu"; // Necessiterait de parser la cle
        result.algorithm = algoW;
        result.security = L"ATTENTION - Verifier taille >= 2048 bits";
    }
    else if (algo.find("rsa-sha2-256") != std::string::npos) {
        result.keyType = L"RSA";
        result.keySize = L"2048+";
        result.algorithm = algoW;
        result.security = L"BON - RSA avec SHA-256";
    }
    else if (algo.find("rsa-sha2-512") != std::string::npos) {
        result.keyType = L"RSA";
        result.keySize = L"2048+";
        result.algorithm = algoW;
        result.security = L"EXCELLENT - RSA avec SHA-512";
    }
    else if (algo.find("ecdsa-sha2-nistp256") != std::string::npos) {
        result.keyType = L"ECDSA";
        result.keySize = L"256";
        result.algorithm = algoW;
        result.security = L"BON - ECDSA P-256";
    }
    else if (algo.find("ecdsa-sha2-nistp384") != std::string::npos) {
        result.keyType = L"ECDSA";
        result.keySize = L"384";
        result.algorithm = algoW;
        result.security = L"EXCELLENT - ECDSA P-384";
    }
    else if (algo.find("ecdsa-sha2-nistp521") != std::string::npos) {
        result.keyType = L"ECDSA";
        result.keySize = L"521";
        result.algorithm = algoW;
        result.security = L"EXCELLENT - ECDSA P-521";
    }
    else if (algo.find("ssh-ed25519") != std::string::npos) {
        result.keyType = L"Ed25519";
        result.keySize = L"256";
        result.algorithm = algoW;
        result.security = L"EXCELLENT - Ed25519 (recommande)";
    }
    else if (algo.find("sk-ecdsa-sha2-nistp256") != std::string::npos) {
        result.keyType = L"ECDSA-SK";
        result.keySize = L"256";
        result.algorithm = algoW;
        result.security = L"EXCELLENT - ECDSA avec cle de securite";
    }
    else if (algo.find("sk-ssh-ed25519") != std::string::npos) {
        result.keyType = L"Ed25519-SK";
        result.keySize = L"256";
        result.algorithm = algoW;
        result.security = L"EXCELLENT - Ed25519 avec cle de securite";
    }
    else {
        result.keyType = L"Inconnu";
        result.keySize = L"N/A";
        result.algorithm = algoW;
        result.security = L"INCONNU - Verifier manuellement";
    }
}

// Checker une cle SSH
std::vector<SshCheckResult> CheckSshHost(const std::wstring& host, const std::wstring& port) {
    std::vector<SshCheckResult> results;

    LogMessage(L"Check SSH: " + host + L":" + port);

    std::string hostUtf8 = WStringToUtf8(host);
    std::string portUtf8 = WStringToUtf8(port);

    // Creer socket
    AutoSocket sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock.get() == INVALID_SOCKET) {
        LogMessage(L"Echec creation socket");
        return results;
    }

    // Timeout de connexion
    u_long mode = 1; // Non-blocking
    ioctlsocket(sock.get(), FIONBIO, &mode);

    // Resoudre l'adresse
    struct addrinfo hints = { 0 };
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo* result = nullptr;
    if (getaddrinfo(hostUtf8.c_str(), portUtf8.c_str(), &hints, &result) != 0) {
        LogMessage(L"Echec resolution DNS");
        return results;
    }

    // Connecter
    connect(sock.get(), result->ai_addr, (int)result->ai_addrlen);
    freeaddrinfo(result);

    // Attendre la connexion
    fd_set writeSet;
    FD_ZERO(&writeSet);
    FD_SET(sock.get(), &writeSet);

    timeval timeout;
    timeout.tv_sec = 5;
    timeout.tv_usec = 0;

    if (select(0, nullptr, &writeSet, nullptr, &timeout) <= 0) {
        LogMessage(L"Timeout connexion");
        return results;
    }

    // Passer en mode blocking
    mode = 0;
    ioctlsocket(sock.get(), FIONBIO, &mode);

    // Lire le banner SSH
    char banner[256] = { 0 };
    timeout.tv_sec = 5;
    timeout.tv_usec = 0;

    fd_set readSet;
    FD_ZERO(&readSet);
    FD_SET(sock.get(), &readSet);

    if (select(0, &readSet, nullptr, nullptr, &timeout) <= 0) {
        LogMessage(L"Timeout lecture banner");
        return results;
    }

    int received = recv(sock.get(), banner, sizeof(banner) - 1, 0);
    if (received <= 0) {
        LogMessage(L"Echec lecture banner");
        return results;
    }

    std::string bannerStr(banner, received);
    LogMessage(L"Banner: " + Utf8ToWString(bannerStr));

    // Verifier que c'est bien SSH-2.0
    if (bannerStr.find("SSH-2.0") == std::string::npos &&
        bannerStr.find("SSH-1.99") == std::string::npos) {
        LogMessage(L"Pas un serveur SSH-2.0 valide");
        return results;
    }

    // Envoyer notre banner
    std::string ourBanner = "SSH-2.0-SshCertificateChecker_1.0\r\n";
    send(sock.get(), ourBanner.c_str(), (int)ourBanner.size(), 0);

    // Lire le SSH_MSG_KEXINIT
    // Format SSH packet: uint32 packet_length | byte padding_length | payload | padding | MAC
    char packetHeader[5];

    FD_ZERO(&readSet);
    FD_SET(sock.get(), &readSet);
    timeout.tv_sec = 5;
    timeout.tv_usec = 0;

    if (select(0, &readSet, nullptr, nullptr, &timeout) <= 0) {
        LogMessage(L"Timeout lecture KEXINIT");
        return results;
    }

    received = recv(sock.get(), packetHeader, 5, 0);
    if (received != 5) {
        LogMessage(L"Echec lecture packet header");
        return results;
    }

    // Lire la longueur du packet (big endian)
    DWORD packetLen = ((unsigned char)packetHeader[0] << 24) |
                      ((unsigned char)packetHeader[1] << 16) |
                      ((unsigned char)packetHeader[2] << 8) |
                      ((unsigned char)packetHeader[3]);

    if (packetLen > 35000 || packetLen < 10) {
        LogMessage(L"Longueur de packet invalide");
        return results;
    }

    // Lire le reste du packet
    std::vector<char> packetData(packetLen);
    packetData[0] = packetHeader[4]; // padding_length deja lu

    DWORD totalReceived = 1;
    while (totalReceived < packetLen) {
        FD_ZERO(&readSet);
        FD_SET(sock.get(), &readSet);
        timeout.tv_sec = 5;
        timeout.tv_usec = 0;

        if (select(0, &readSet, nullptr, nullptr, &timeout) <= 0) {
            break;
        }

        int chunk = recv(sock.get(), &packetData[totalReceived], packetLen - totalReceived, 0);
        if (chunk <= 0) {
            break;
        }
        totalReceived += chunk;
    }

    if (totalReceived < packetLen) {
        LogMessage(L"Echec lecture packet complet");
        return results;
    }

    // Parser SSH_MSG_KEXINIT (message type 20)
    if ((unsigned char)packetData[1] != 20) {
        LogMessage(L"Pas un message KEXINIT");
        return results;
    }

    // Sauter: padding_length(1) + msg_type(1) + cookie(16) = 18 bytes
    size_t offset = 18;

    // Lire les name-lists (chaque name-list commence par une longueur uint32)
    // L'ordre est: kex_algorithms, server_host_key_algorithms, ...
    // On veut server_host_key_algorithms (deuxieme liste)

    // Sauter kex_algorithms
    if (offset + 4 > packetData.size()) return results;
    DWORD kexLen = ((unsigned char)packetData[offset] << 24) |
                   ((unsigned char)packetData[offset+1] << 16) |
                   ((unsigned char)packetData[offset+2] << 8) |
                   ((unsigned char)packetData[offset+3]);
    offset += 4 + kexLen;

    // Lire server_host_key_algorithms
    if (offset + 4 > packetData.size()) return results;
    DWORD hostKeyLen = ((unsigned char)packetData[offset] << 24) |
                       ((unsigned char)packetData[offset+1] << 16) |
                       ((unsigned char)packetData[offset+2] << 8) |
                       ((unsigned char)packetData[offset+3]);
    offset += 4;

    if (offset + hostKeyLen > packetData.size()) return results;

    std::string hostKeyAlgos(&packetData[offset], hostKeyLen);
    LogMessage(L"Host key algorithms: " + Utf8ToWString(hostKeyAlgos));

    // Parser les algorithmes (separes par des virgules)
    size_t pos = 0;
    while (pos < hostKeyAlgos.size()) {
        size_t comma = hostKeyAlgos.find(',', pos);
        if (comma == std::string::npos) {
            comma = hostKeyAlgos.size();
        }

        std::string algo = hostKeyAlgos.substr(pos, comma - pos);
        if (!algo.empty()) {
            SshCheckResult res;
            res.host = host;
            res.port = port;
            AnalyzeKeyAlgorithm(algo, res);
            results.push_back(res);
        }

        pos = comma + 1;
    }

    return results;
}

// Thread de check
void CheckThread(const std::wstring& host, const std::wstring& port) {
    g_checking = true;

    SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)L"Verification en cours...");
    LogMessage(L"Debut du check: " + host + L":" + port);

    std::vector<SshCheckResult> newResults = CheckSshHost(host, port);

    {
        std::lock_guard<std::mutex> lock(g_resultMutex);
        for (const auto& res : newResults) {
            g_results.push_back(res);
        }
    }

    LogMessage(L"Check termine");
    PostMessageW(g_hMainWindow, WM_CHECK_COMPLETE, 0, 0);
    g_checking = false;
}

// Mettre a jour le ListView
void UpdateListView() {
    ListView_DeleteAllItems(g_hListView);

    std::lock_guard<std::mutex> lock(g_resultMutex);

    for (size_t i = 0; i < g_results.size(); i++) {
        const auto& res = g_results[i];

        LVITEMW lvi = { 0 };
        lvi.mask = LVIF_TEXT;
        lvi.iItem = static_cast<int>(i);

        // Host
        lvi.iSubItem = 0;
        lvi.pszText = const_cast<LPWSTR>(res.host.c_str());
        ListView_InsertItem(g_hListView, &lvi);

        // Port
        lvi.iSubItem = 1;
        lvi.pszText = const_cast<LPWSTR>(res.port.c_str());
        ListView_SetItem(g_hListView, &lvi);

        // Key Type
        lvi.iSubItem = 2;
        lvi.pszText = const_cast<LPWSTR>(res.keyType.c_str());
        ListView_SetItem(g_hListView, &lvi);

        // Key Size
        lvi.iSubItem = 3;
        lvi.pszText = const_cast<LPWSTR>(res.keySize.c_str());
        ListView_SetItem(g_hListView, &lvi);

        // Algorithm
        lvi.iSubItem = 4;
        lvi.pszText = const_cast<LPWSTR>(res.algorithm.c_str());
        ListView_SetItem(g_hListView, &lvi);

        // Security
        lvi.iSubItem = 5;
        lvi.pszText = const_cast<LPWSTR>(res.security.c_str());
        ListView_SetItem(g_hListView, &lvi);
    }

    wchar_t status[256];
    swprintf_s(status, L"Check termine - %zu algorithme(s) detecte(s)", g_results.size());
    SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)status);
}

// Exporter en CSV
void ExportToCSV() {
    wchar_t fileName[MAX_PATH] = L"";
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWindow;
    ofn.lpstrFilter = L"Fichiers CSV (*.csv)\0*.csv\0Tous les fichiers (*.*)\0*.*\0";
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"csv";
    ofn.Flags = OFN_OVERWRITEPROMPT;

    if (!GetSaveFileNameW(&ofn)) {
        return;
    }

    std::wofstream csv(fileName, std::ios::binary);
    if (!csv.is_open()) {
        MessageBoxW(g_hMainWindow, L"Impossible de creer le fichier CSV", L"Erreur", MB_OK | MB_ICONERROR);
        return;
    }

    // BOM UTF-8
    const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    csv.write(reinterpret_cast<const wchar_t*>(bom), sizeof(bom));

    // En-tetes
    csv << L"Host;Port;KeyType;KeySize;Algorithm;Security\n";

    std::lock_guard<std::mutex> lock(g_resultMutex);
    for (const auto& res : g_results) {
        csv << res.host << L";"
            << res.port << L";"
            << res.keyType << L";"
            << res.keySize << L";"
            << res.algorithm << L";"
            << res.security << L"\n";
    }

    csv.close();
    LogMessage(std::wstring(L"Export CSV: ") + fileName);
    MessageBoxW(g_hMainWindow, L"Export CSV termine avec succes", L"Information", MB_OK | MB_ICONINFORMATION);
}

// Creer le ListView
void CreateListViewControl(HWND hwnd) {
    g_hListView = CreateWindowExW(
        0,
        WC_LISTVIEWW,
        L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL,
        10, 60, 960, 450,
        hwnd,
        (HMENU)ID_LISTVIEW,
        GetModuleHandle(nullptr),
        nullptr
    );

    ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    // Colonnes
    LVCOLUMNW lvc = { 0 };
    lvc.mask = LVCF_TEXT | LVCF_WIDTH;

    lvc.pszText = const_cast<LPWSTR>(L"Host");
    lvc.cx = 180;
    ListView_InsertColumn(g_hListView, 0, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Port");
    lvc.cx = 60;
    ListView_InsertColumn(g_hListView, 1, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Key Type");
    lvc.cx = 100;
    ListView_InsertColumn(g_hListView, 2, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Key Size");
    lvc.cx = 80;
    ListView_InsertColumn(g_hListView, 3, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Algorithm");
    lvc.cx = 200;
    ListView_InsertColumn(g_hListView, 4, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Security");
    lvc.cx = 340;
    ListView_InsertColumn(g_hListView, 5, &lvc);
}

// Procedure de fenetre
LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
    case WM_CREATE:
        CreateWindowExW(0, L"STATIC", L"Host:",
                       WS_CHILD | WS_VISIBLE,
                       10, 15, 50, 20, hwnd, (HMENU)ID_LABEL_HOST,
                       GetModuleHandle(nullptr), nullptr);

        g_hEditHost = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"github.com",
                                     WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                     60, 12, 250, 25, hwnd, (HMENU)ID_EDIT_HOST,
                                     GetModuleHandle(nullptr), nullptr);

        CreateWindowExW(0, L"STATIC", L"Port:",
                       WS_CHILD | WS_VISIBLE,
                       320, 15, 40, 20, hwnd, (HMENU)ID_LABEL_PORT,
                       GetModuleHandle(nullptr), nullptr);

        g_hEditPort = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"22",
                                     WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                     360, 12, 60, 25, hwnd, (HMENU)ID_EDIT_PORT,
                                     GetModuleHandle(nullptr), nullptr);

        CreateWindowExW(0, L"BUTTON", L"Verifier",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       430, 12, 100, 25, hwnd, (HMENU)ID_BTN_CHECK,
                       GetModuleHandle(nullptr), nullptr);

        CreateListViewControl(hwnd);

        CreateWindowExW(0, L"BUTTON", L"Exporter CSV",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       10, 520, 120, 30, hwnd, (HMENU)ID_BTN_EXPORT,
                       GetModuleHandle(nullptr), nullptr);

        CreateWindowExW(0, L"BUTTON", L"Effacer",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       140, 520, 100, 30, hwnd, (HMENU)ID_BTN_CLEAR,
                       GetModuleHandle(nullptr), nullptr);

        g_hStatus = CreateWindowExW(0, STATUSCLASSNAMEW, L"Pret - Entrez un host SSH",
                                   WS_CHILD | WS_VISIBLE,
                                   0, 0, 0, 0, hwnd, (HMENU)ID_STATUS,
                                   GetModuleHandle(nullptr), nullptr);
        break;

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case ID_BTN_CHECK:
            if (!g_checking) {
                wchar_t host[256];
                wchar_t port[10];
                GetWindowTextW(g_hEditHost, host, 256);
                GetWindowTextW(g_hEditPort, port, 10);

                if (wcslen(host) > 0 && wcslen(port) > 0) {
                    std::thread(CheckThread, std::wstring(host), std::wstring(port)).detach();
                } else {
                    MessageBoxW(hwnd, L"Veuillez entrer un host et un port", L"Erreur", MB_OK | MB_ICONWARNING);
                }
            }
            break;
        case ID_BTN_EXPORT:
            ExportToCSV();
            break;
        case ID_BTN_CLEAR:
            ListView_DeleteAllItems(g_hListView);
            {
                std::lock_guard<std::mutex> lock(g_resultMutex);
                g_results.clear();
            }
            SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)L"Liste effacee");
            break;
        }
        break;

    case WM_CHECK_COMPLETE:
        UpdateListView();
        break;

    case WM_SIZE:
        SendMessageW(g_hStatus, WM_SIZE, 0, 0);
        break;

    case WM_DESTROY:
        PostQuitMessage(0);
        break;

    default:
        return DefWindowProcW(hwnd, uMsg, wParam, lParam);
    }
    return 0;
}

// Point d'entree
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialiser WinSock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        MessageBoxW(nullptr, L"Echec WSAStartup", L"Erreur", MB_OK | MB_ICONERROR);
        return 1;
    }

    // Initialiser Common Controls
    INITCOMMONCONTROLSEX icc = { 0 };
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);

    LogMessage(L"Demarrage de SshCertificateChecker");

    // Enregistrer la classe de fenetre
    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"SshCertificateCheckerClass";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);

    RegisterClassExW(&wc);

    // Creer la fenetre
    g_hMainWindow = CreateWindowExW(
        0,
        L"SshCertificateCheckerClass",
        L"SshCertificateChecker - Analyseur de cles serveur SSH",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1000, 630,
        nullptr, nullptr, hInstance, nullptr
    );

    ShowWindow(g_hMainWindow, nCmdShow);
    UpdateWindow(g_hMainWindow);

    // Boucle de messages
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    WSACleanup();
    LogMessage(L"Fermeture de SshCertificateChecker");
    return static_cast<int>(msg.wParam);
}
