#include "auth.hpp"

#include <sddl.h>
#include <lmcons.h>
#include <shellapi.h>
#include <sstream>
#include <iomanip>
#include <mutex>
#include <fstream>
#include <array>
#include <bcrypt.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace utils {

std::string get_hwid() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return "UNKNOWN-HWID";
    }
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    std::string result = "UNKNOWN-HWID";
    if (len > 0) {
        std::vector<unsigned char> buffer(len);
        if (GetTokenInformation(token, TokenUser, buffer.data(), len, &len)) {
            auto* user = reinterpret_cast<TOKEN_USER*>(buffer.data());
            LPSTR sidStr = nullptr;
            if (ConvertSidToStringSidA(user->User.Sid, &sidStr) && sidStr) {
                result = sidStr;
                LocalFree(sidStr);
            }
        }
    }
    CloseHandle(token);
    return result;
}

std::time_t string_to_timet(std::string timestamp) {
    if (timestamp.empty()) return 0;
    return static_cast<std::time_t>(std::strtoll(timestamp.c_str(), nullptr, 10));
}

std::tm timet_to_tm(time_t timestamp) {
    std::tm result{};
    localtime_s(&result, &timestamp);
    return result;
}

} // namespace utils

namespace {

constexpr const char* kCloudflareDnsServers = "1.1.1.1,1.0.0.1";
constexpr const char* kCloudflareDohIps[2] = { "1.1.1.1", "1.0.0.1" };

std::string get_pc_user() {
    char name[UNLEN + 1] = {};
    DWORD size = UNLEN + 1;
    if (GetUserNameA(name, &size) && size > 0) {
        return std::string(name);
    }
    return "Unknown";
}

std::string url_encode(const std::string& value) {
    if (value.empty()) return "";
    char* raw = curl_easy_escape(nullptr, value.data(), static_cast<int>(value.size()));
    if (!raw) return value;
    std::string res(raw);
    curl_free(raw);
    return res;
}

size_t write_cb(void* contents, size_t size, size_t nmemb, void* userp) {
    const size_t total = size * nmemb;
    auto* out = static_cast<std::string*>(userp);
    out->append(static_cast<const char*>(contents), total);
    return total;
}

std::string extract_host(const std::string& url) {
    size_t pos = url.find("://");
    size_t start = (pos == std::string::npos) ? 0 : pos + 3;
    size_t end = url.find_first_of(":/", start);
    return url.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

std::vector<std::string> resolve_host_cloudflare_doh(const std::string& host) {
    static std::mutex cache_mutex;
    static std::string cached_host;
    static std::vector<std::string> cached_ips;
    static std::chrono::steady_clock::time_point cached_at{};

    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        if (cached_host == host && !cached_ips.empty() &&
            std::chrono::steady_clock::now() - cached_at < std::chrono::minutes(5)) {
            return cached_ips;
        }
    }

    for (const char* doh_ip : kCloudflareDohIps) {
        CURL* curl = curl_easy_init();
        if (!curl) continue;

        std::string doh_url = std::string("https://") + doh_ip + "/dns-query?name=" + url_encode(host) + "&type=A";
        std::string body;
        struct curl_slist* headers = curl_slist_append(nullptr, "Accept: application/dns-json");

        curl_easy_setopt(curl, CURLOPT_URL, doh_url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);

        const CURLcode res = curl_easy_perform(curl);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res == CURLE_OK && !body.empty()) {
            try {
                auto j = nlohmann::json::parse(body);
                if (j.contains("Answer") && j["Answer"].is_array()) {
                    std::vector<std::string> ips;
                    for (const auto& ans : j["Answer"]) {
                        if (ans.value("type", 0) == 1 && ans.contains("data") && ans["data"].is_string()) {
                            ips.push_back(ans["data"].get<std::string>());
                        }
                    }
                    if (!ips.empty()) {
                        std::lock_guard<std::mutex> lock(cache_mutex);
                        cached_host = host;
                        cached_ips = ips;
                        cached_at = std::chrono::steady_clock::now();
                        return ips;
                    }
                }
            } catch (...) {}
        }
    }
    return {};
}

std::string json_str(const nlohmann::json& j, const std::string& key) {
    if (!j.contains(key) || j[key].is_null()) return "";
    if (j[key].is_string()) return j[key].get<std::string>();
    return j[key].dump();
}

std::vector<unsigned char> hex_to_bytes(const std::string& hex) {
    std::vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        unsigned int byte = 0;
        std::istringstream iss(hex.substr(i, 2));
        iss >> std::hex >> byte;
        out.push_back(static_cast<unsigned char>(byte));
    }
    return out;
}

std::string ensure_trailing_slash(std::string u) {
    if (!u.empty() && u.back() != '/') u.push_back('/');
    return u;
}

} // namespace

namespace BXTAuth {

bool api::debug = false;

void api::setDebug(bool value) { api::debug = value; }

void api::debugInfo(std::string data, std::string target_url, std::string resp, std::string headers) {
    if (!api::debug) return;
    std::cout << "\n[BXTAuth Debug] URL: " << target_url
              << "\n[BXTAuth Debug] Data: " << data
              << "\n[BXTAuth Debug] Headers: " << headers
              << "\n[BXTAuth Debug] Response: " << resp << "\n";
}

std::string api::req(std::string data, const std::string& target_url) {
    static std::once_flag init_flag;
    std::call_once(init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });

    const std::string final_url = ensure_trailing_slash(target_url.empty() ? url : target_url);
    const std::string host = extract_host(final_url);

    std::vector<std::string> targets = resolve_host_cloudflare_doh(host);
    targets.push_back("");

    for (const std::string& cf_ip : targets) {
        CURL* curl = curl_easy_init();
        if (!curl) return "";

        std::string body, headers;
        struct curl_slist* resolve_list = nullptr;
        if (!cf_ip.empty()) {
            std::string entry = host + ":443:" + cf_ip;
            resolve_list = curl_slist_append(resolve_list, entry.c_str());
            curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve_list);
        }

        curl_easy_setopt(curl, CURLOPT_DNS_SERVERS, kCloudflareDnsServers);
        curl_easy_setopt(curl, CURLOPT_URL, final_url.c_str());
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "BXTAuth");
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, data.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(data.size()));
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &headers);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 8L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
        if (block_proxy) curl_easy_setopt(curl, CURLOPT_PROXY, "");

        const CURLcode res = curl_easy_perform(curl);
        curl_easy_cleanup(curl);
        if (resolve_list) curl_slist_free_all(resolve_list);

        if (res == CURLE_OK) {
            debugInfo(data, final_url, body, headers);
            return body;
        }
    }
    return "";
}

void api::init() {
    std::string post_data = "type=init&ver=" + url_encode(version) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    std::string raw = req(post_data, url);
    if (raw == "BXTAuth_Invalid" || raw.empty()) {
        response.success = false;
        response.message = raw.empty() ? "Connection failed" : "Application not found";
        return;
    }
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    if (response.success) {
        sessionid = json.value("sessionid", "");
        if (json.contains("appinfo") && json["appinfo"].is_object()) {
            const auto& info = json["appinfo"];
            app_data.numUsers = json_str(info, "numUsers");
            app_data.numOnlineUsers = json_str(info, "numOnlineUsers");
            app_data.numKeys = json_str(info, "numKeys");
            app_data.version = json_str(info, "version");
            app_data.customerPanelLink = json_str(info, "customerPanelLink");
            app_data.downloadLink = json_str(info, "download");
        }
    }
}

void api::login(std::string username, std::string password, std::string code) {
    std::string post_data = "type=login&username=" + url_encode(username) + "&pass=" + url_encode(password)
        + "&hwid=" + url_encode(utils::get_hwid()) + "&sessionid=" + url_encode(sessionid)
        + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    if (!code.empty()) post_data += "&code=" + url_encode(code);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    if (response.success && json.contains("info") && json["info"].is_object()) load_user_data(json["info"]);
}

void api::regstr(std::string username, std::string password, std::string key, std::string email) {
    std::string post_data = "type=register&username=" + url_encode(username) + "&pass=" + url_encode(password)
        + "&key=" + url_encode(key) + "&email=" + url_encode(email) + "&hwid=" + url_encode(utils::get_hwid())
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    if (response.success && json.contains("info") && json["info"].is_object()) load_user_data(json["info"]);
}

void api::upgrade(std::string username, std::string key) {
    std::string post_data = "type=upgrade&username=" + url_encode(username) + "&key=" + url_encode(key)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
}

void api::license(std::string key, std::string code) {
    std::string post_data = "type=license&key=" + url_encode(key) + "&hwid=" + url_encode(utils::get_hwid())
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    if (!code.empty()) post_data += "&code=" + url_encode(code);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    if (response.success && json.contains("info") && json["info"].is_object()) load_user_data(json["info"]);
}

void api::check(bool check_paid) {
    std::string post_data = "type=check&sessionid=" + url_encode(sessionid)
        + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    if (check_paid) post_data += "&check_paid=true";
    load_response_data(nlohmann::json::parse(req(post_data, url)));
}

void api::setvar(std::string var, std::string vardata) {
    std::string post_data = "type=setvar&var=" + url_encode(var) + "&data=" + url_encode(vardata)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
}

std::string api::getvar(std::string var) {
    std::string post_data = "type=getvar&var=" + url_encode(var)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    return response.success ? json_str(json, "response") : "";
}

void api::ban(std::string reason) {
    std::string post_data = "type=ban&reason=" + url_encode(reason)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
}

std::string api::var(std::string varid) {
    std::string post_data = "type=var&varid=" + url_encode(varid)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    return response.success ? json_str(json, "message") : "";
}

void api::log(std::string msg) {
    std::string post_data = "type=log&pcuser=" + url_encode(get_pc_user()) + "&message=" + url_encode(msg)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    std::string raw = req(post_data, url);
    if (raw.empty()) { response.success = true; response.message = "Logged"; return; }
    load_response_data(nlohmann::json::parse(raw));
}

bool api::checkblack() {
    std::string post_data = "type=checkblacklist&hwid=" + url_encode(utils::get_hwid())
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
    return response.success;
}

std::string api::webhook(std::string id, std::string params, std::string body, std::string contenttype) {
    std::string post_data = "type=webhook&webid=" + url_encode(id) + "&params=" + url_encode(params)
        + "&body=" + url_encode(body) + "&conttype=" + url_encode(contenttype)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    return response.success ? json_str(json, "response") : "";
}

std::vector<unsigned char> api::download(std::string fileid) {
    std::string post_data = "type=file&fileid=" + url_encode(fileid)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    if (response.success && json.contains("contents") && json["contents"].is_string()) {
        return hex_to_bytes(json["contents"].get<std::string>());
    }
    return {};
}

void api::chatget(std::string channel) {
    std::string post_data = "type=chatget&channel=" + url_encode(channel)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_channel_data(nlohmann::json::parse(req(post_data, url)));
}

bool api::chatsend(std::string message, std::string channel) {
    std::string post_data = "type=chatsend&message=" + url_encode(message) + "&channel=" + url_encode(channel)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
    return response.success;
}

void api::changeUsername(std::string newusername) {
    std::string post_data = "type=changeUsername&newUsername=" + url_encode(newusername)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
}

std::string api::fetchonline() {
    std::string post_data = "type=fetchOnline&sessionid=" + url_encode(sessionid)
        + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    return json.contains("users") ? json["users"].dump() : "";
}

void api::fetchstats() {
    std::string post_data = "type=fetchStats&sessionid=" + url_encode(sessionid)
        + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    if (response.success && json.contains("appinfo") && json["appinfo"].is_object()) {
        const auto& info = json["appinfo"];
        app_data.numUsers = json_str(info, "numUsers");
        app_data.numOnlineUsers = json_str(info, "numOnlineUsers");
        app_data.numKeys = json_str(info, "numKeys");
        app_data.version = json_str(info, "version");
        app_data.customerPanelLink = json_str(info, "customerPanelLink");
    }
}

void api::forgot(std::string username, std::string email) {
    std::string post_data = "type=forgot&username=" + url_encode(username) + "&email=" + url_encode(email)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
}

void api::logout() {
    std::string post_data = "type=logout&sessionid=" + url_encode(sessionid)
        + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
}

void api::web_login() { response.success = false; response.message = "Web login requires local HTTP listener."; }

void api::button(std::string value) {
    std::string post_data = "type=button&button=" + url_encode(value)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    std::string raw = req(post_data, url);
    if (!raw.empty()) load_response_data(nlohmann::json::parse(raw));
}

api::Tfa& api::enable2fa(std::string code) {
    std::string post_data = "type=2faenable&code=" + url_encode(code)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    auto json = nlohmann::json::parse(req(post_data, url));
    load_response_data(json);
    if (json.contains("2fa") && json["2fa"].is_object()) {
        tfa.secret = json["2fa"].value("secret_code", "");
        tfa.link = json["2fa"].value("QRCode", "");
    }
    return tfa;
}

api::Tfa& api::disable2fa(std::string code) {
    std::string post_data = "type=2fadisable&code=" + url_encode(code)
        + "&sessionid=" + url_encode(sessionid) + "&name=" + url_encode(name) + "&ownerid=" + url_encode(ownerid);
    load_response_data(nlohmann::json::parse(req(post_data, url)));
    return tfa;
}

api::Tfa& api::Tfa::handleInput(BXTAuth::api& apiInstance) {
    std::string code; std::cin >> code; apiInstance.enable2fa(code); return *this;
}
void api::Tfa::QrCode() { if (!link.empty()) ShellExecuteA(nullptr, "open", link.c_str(), nullptr, nullptr, SW_SHOWNORMAL); }

void api::start_ban_monitor(int interval_seconds, bool check_session, std::function<void()> on_ban) {
    stop_ban_monitor();
    ban_monitor_detected_.store(false);
    ban_monitor_running_.store(true);
    ban_monitor_thread_ = std::thread([this, interval_seconds, check_session, on_ban]() {
        const int sleep_sec = interval_seconds < 5 ? 5 : interval_seconds;
        while (ban_monitor_running_.load()) {
            for (int i = 0; i < sleep_sec * 10 && ban_monitor_running_.load(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (!ban_monitor_running_.load()) break;
            try {
                bool banned = checkblack();
                if (!banned && check_session) { check(); if (!response.success) banned = true; }
                if (banned) { ban_monitor_detected_.store(true); if (on_ban) on_ban(); break; }
            } catch (...) {}
        }
        ban_monitor_running_.store(false);
    });
}
void api::stop_ban_monitor() { ban_monitor_running_.store(false); if (ban_monitor_thread_.joinable()) ban_monitor_thread_.join(); }
bool api::ban_monitor_running() const { return ban_monitor_running_.load(); }
bool api::ban_monitor_detected() const { return ban_monitor_detected_.load(); }

std::string api::expiry_remaining(const std::string& expiry) {
    const std::time_t exp = utils::string_to_timet(expiry), now = std::time(nullptr);
    if (exp <= 0 || exp <= now) return "expired";
    long long rem = static_cast<long long>(exp - now);
    std::ostringstream oss;
    if (rem / 86400 > 0) oss << (rem / 86400) << "d ";
    oss << ((rem % 86400) / 3600) << "h " << ((rem % 3600) / 60) << "m " << (rem % 60) << "s";
    return oss.str();
}
void api::init_fail_delay() { Sleep(kInitFailSleepMs); }
void api::bad_input_delay() { Sleep(kBadInputSleepMs); }
void api::close_delay() { Sleep(kCloseSleepMs); }
bool api::lockout_active(const lockout_state& s) { return std::chrono::steady_clock::now() < s.locked_until; }
int api::lockout_remaining_ms(const lockout_state& s) {
    if (!lockout_active(s)) return 0;
    return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(s.locked_until - std::chrono::steady_clock::now()).count());
}
void api::record_login_fail(lockout_state& s, int max_attempts, int lock_seconds) {
    if (lockout_active(s)) return;
    if (++s.fails >= max_attempts) { s.fails = 0; s.locked_until = std::chrono::steady_clock::now() + std::chrono::seconds(lock_seconds); }
}
void api::reset_lockout(lockout_state& s) { s.fails = 0; s.locked_until = std::chrono::steady_clock::time_point{}; }

} // namespace BXTAuth
