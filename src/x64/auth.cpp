#include "auth.hpp"

#include <sddl.h>
#include <lmcons.h>
#include <shellapi.h>
#include <winhttp.h>
#include <iomanip>
#include <cstdint>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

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
    std::unique_ptr<char, decltype(&curl_free)> raw(
        curl_easy_escape(nullptr, value.data(), static_cast<int>(value.size())),
        curl_free
    );
    return raw ? std::string(raw.get()) : value;
}

size_t write_string_cb(void* contents, size_t size, size_t nmemb, void* userp) {
    const size_t total = size * nmemb;
    auto* buf = static_cast<bxtauth_detail::ResponseBuffer*>(userp);
    if (!bxtauth_detail::append_response(*buf, static_cast<const char*>(contents), total)) {
        return 0;
    }
    return total;
}

size_t write_header_cb(char* buffer, size_t size, size_t nitems, void* userp) {
    const size_t total = size * nitems;
    auto* out = static_cast<std::string*>(userp);
    out->append(buffer, total);
    return total;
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
        bxtauth_detail::ResponseBuffer buf{};
        buf.limit = 65536;

        struct curl_slist* headers = nullptr;
        headers = curl_slist_append(headers, "Accept: application/dns-json");

        curl_easy_setopt(curl, CURLOPT_URL, doh_url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_string_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 4L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);

        const CURLcode res = curl_easy_perform(curl);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res == CURLE_OK && !buf.body.empty()) {
            try {
                auto j = nlohmann::json::parse(buf.body);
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
            } catch (...) {
            }
        }
    }
    return {};
}

std::string get_exe_hash() {
    char module_path[MAX_PATH] = {};
    if (GetModuleFileNameA(nullptr, module_path, MAX_PATH) == 0) {
        return "";
    }
    try {
        return bxtauth_detail::file_md5(std::filesystem::path(module_path));
    } catch (...) {
        return "";
    }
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
    if (!u.empty() && u.back() != '/') {
        u.push_back('/');
    }
    return u;
}

} // namespace

namespace BXTAuth {

bool api::debug = false;

void api::setDebug(bool value) {
    api::debug = value;
}

void api::debugInfo(std::string data, std::string url, std::string response, std::string headers) {
    if (!api::debug) return;
    std::cout << "\n[BXTAuth Debug] URL: " << url
              << "\n[BXTAuth Debug] Data: " << data
              << "\n[BXTAuth Debug] Headers: " << headers
              << "\n[BXTAuth Debug] Response: " << response << "\n";
}

api::~api() {
    stop_ban_monitor();
    {
        std::lock_guard<std::mutex> lock(heartbeat_mutex_);
        heartbeat_stop_ = true;
    }
    heartbeat_cv_.notify_all();
    if (heartbeat_thread_.joinable()) {
        heartbeat_thread_.join();
    }
}

std::string api::protect_field(const std::string& in, bool /*encrypt*/) const {
    constexpr unsigned char kMask = 0x5A;
    std::string out = in;
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<char>(static_cast<unsigned char>(out[i]) ^ static_cast<unsigned char>(kMask + (i & 0x1F)));
    }
    return out;
}

void api::enable_secure_strings(bool enable) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    if (enable && !secure_strings_enabled_) {
        name_enc_ = protect_field(name, true);
        ownerid_enc_ = protect_field(ownerid, true);
        version_enc_ = protect_field(version, true);
        url_enc_ = protect_field(url, true);
        path_enc_ = protect_field(path, true);
        for (std::string* f : { &name, &ownerid, &version, &url, &path }) {
            if (!f->empty()) SecureZeroMemory(f->data(), f->size());
            f->clear();
        }
        secure_strings_enabled_ = true;
    } else if (!enable && secure_strings_enabled_) {
        name = protect_field(name_enc_, false);
        ownerid = protect_field(ownerid_enc_, false);
        version = protect_field(version_enc_, false);
        url = protect_field(url_enc_, false);
        path = protect_field(path_enc_, false);
        secure_strings_enabled_ = false;
    }
}

std::string api::get_name() const { return secure_strings_enabled_ ? protect_field(name_enc_, false) : name; }
std::string api::get_ownerid() const { return secure_strings_enabled_ ? protect_field(ownerid_enc_, false) : ownerid; }
std::string api::get_version() const { return secure_strings_enabled_ ? protect_field(version_enc_, false) : version; }
std::string api::get_url() const { return secure_strings_enabled_ ? protect_field(url_enc_, false) : url; }
std::string api::get_path() const { return secure_strings_enabled_ ? protect_field(path_enc_, false) : path; }

uint64_t api::compute_auth_seal(uint64_t nonce, long long window) const {
    return (nonce ^ 0x9E3779B97F4A7C15ULL) + static_cast<uint64_t>(window) * 0xBF58476D1CE4E5B9ULL;
}

void api::reset_auth_runtime() {
    LoggedIn.store(false);
    auth_nonce_.store(0);
    auth_window_.store(0);
    auth_seal_.store(0);
}

void api::mark_authenticated() {
    std::random_device rd;
    uint64_t nonce = (static_cast<uint64_t>(rd()) << 32) | static_cast<uint64_t>(rd());
    long long window = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count() / 60;
    auth_nonce_.store(nonce);
    auth_window_.store(window);
    auth_seal_.store(compute_auth_seal(nonce, window));
    LoggedIn.store(true);
}

void api::refresh_auth_runtime() {
    if (!LoggedIn.load()) return;
    long long window = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count() / 60;
    uint64_t nonce = auth_nonce_.load();
    auth_window_.store(window);
    auth_seal_.store(compute_auth_seal(nonce, window));
}

bool api::has_active_subscription() const {
    const std::time_t now = std::time(nullptr);
    for (const auto& sub : user_data.subscriptions) {
        const std::time_t exp = utils::string_to_timet(sub.expiry);
        if (exp == 0 || exp > now) return true;
    }
    return false;
}

bool api::local_auth_valid(bool require_paid, bool /*require_fresh*/) const {
    if (!LoggedIn.load() || !initialized || sessionid.empty()) return false;
    const uint64_t nonce = auth_nonce_.load();
    const long long window = auth_window_.load();
    if (auth_seal_.load() != compute_auth_seal(nonce, window)) return false;
    if (require_paid && !response.isPaid) return false;
    return true;
}

bool api::authenticated(bool require_paid) const {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    return local_auth_valid(require_paid, false);
}

void api::checkInit() {
    if (!initialized) {
        response.success = false;
        response.message = "Please initialize first.";
        throw request_error("Please initialize first.");
    }
}

void api::start_heartbeat() {
    // No background thread spawned unless explicitly desired; session stays valid via check().
}

std::string api::req(std::string data, const std::string& target_url) {
    static std::once_flag curl_init_flag;
    std::call_once(curl_init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });

    const std::string final_url = ensure_trailing_slash(target_url.empty() ? get_url() : target_url);
    const auto endpoint = bxtauth_detail::parse_api_endpoint(final_url);

    const std::vector<std::string> cf_ips = resolve_host_cloudflare_doh(endpoint.host);
    std::vector<std::string> targets = cf_ips;
    targets.push_back(""); // system DNS fallback

    CURLcode last_code = CURLE_COULDNT_CONNECT;
    for (const std::string& cf_ip : targets) {
        CURL* curl = curl_easy_init();
        if (!curl) {
            throw request_error("Failed to initialize libcurl.");
        }

        bxtauth_detail::ResponseBuffer body_buf{};
        body_buf.limit = max_api_response_bytes;
        std::string resp_headers;

        struct curl_slist* resolve_list = nullptr;
        if (!cf_ip.empty()) {
            std::string entry = endpoint.host + ":443:" + cf_ip;
            resolve_list = curl_slist_append(resolve_list, entry.c_str());
            curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve_list);
        }

        // Also configure Cloudflare DNS servers when libcurl is built with c-ares
        curl_easy_setopt(curl, CURLOPT_DNS_SERVERS, kCloudflareDnsServers);
        curl_easy_setopt(curl, CURLOPT_URL, endpoint.url.c_str());
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "BXTAuth");
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, data.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(data.size()));
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_string_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body_buf);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, write_header_cb);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &resp_headers);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 8L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

        if (block_proxy) {
            curl_easy_setopt(curl, CURLOPT_PROXY, "");
        }

        last_code = curl_easy_perform(curl);
        curl_easy_cleanup(curl);
        if (resolve_list) curl_slist_free_all(resolve_list);

        if (last_code == CURLE_OK) {
            debugInfo(data, endpoint.url, body_buf.body, resp_headers);
            return body_buf.body;
        }
    }

    throw request_error(std::string("Network request failed: ") + curl_easy_strerror(last_code));
}

void api::init() {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    reset_auth_runtime();
    initialized = false;

    const std::string app_name = get_name();
    const std::string app_owner = get_ownerid();
    const std::string app_ver = get_version();
    const std::string app_url = get_url();

    std::string post_data =
        "type=init"
        "&ver=" + url_encode(app_ver) +
        "&hash=" + url_encode(get_exe_hash()) +
        "&name=" + url_encode(app_name) +
        "&ownerid=" + url_encode(app_owner);

    const std::string raw = req(post_data, app_url);
    if (raw == "BXTAuth_Invalid") {
        response.success = false;
        response.message = "Application not found.";
        return;
    }

    auto json = nlohmann::json::parse(raw);
    bxtauth_detail::validate_api_reply(json, app_owner);
    load_response_data(json);

    if (response.success) {
        sessionid = json.value("sessionid", "");
        if (json.contains("appinfo") && json["appinfo"].is_object()) {
            const auto& info = json["appinfo"];
            app_data.numUsers = bxtauth_detail::json_text(info, "numUsers");
            app_data.numOnlineUsers = bxtauth_detail::json_text(info, "numOnlineUsers");
            app_data.numKeys = bxtauth_detail::json_text(info, "numKeys");
            app_data.version = bxtauth_detail::json_text(info, "version");
            app_data.customerPanelLink = bxtauth_detail::json_text(info, "customerPanelLink");
            app_data.downloadLink = bxtauth_detail::json_text(info, "download");
        }
        initialized = true;
    } else if (json.contains("download") && json["download"].is_string()) {
        app_data.downloadLink = json["download"].get<std::string>();
    }
}

void api::login(std::string username, std::string password, std::string code) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    const std::string hwid = utils::get_hwid();
    std::string post_data =
        "type=login"
        "&username=" + url_encode(username) +
        "&pass=" + url_encode(password) +
        "&hwid=" + url_encode(hwid) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    if (!code.empty()) {
        post_data += "&code=" + url_encode(code);
    }

    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    bxtauth_detail::validate_api_reply(json, get_ownerid());
    load_response_data(json);
    if (response.success) {
        if (json.contains("info") && json["info"].is_object()) {
            load_user_data(json["info"]);
        }
        mark_authenticated();
    }
}

void api::regstr(std::string username, std::string password, std::string key, std::string email) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=register"
        "&username=" + url_encode(username) +
        "&pass=" + url_encode(password) +
        "&key=" + url_encode(key) +
        "&email=" + url_encode(email) +
        "&hwid=" + url_encode(utils::get_hwid()) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());

    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    bxtauth_detail::validate_api_reply(json, get_ownerid());
    load_response_data(json);
    if (response.success) {
        if (json.contains("info") && json["info"].is_object()) {
            load_user_data(json["info"]);
        }
        mark_authenticated();
    }
}

void api::upgrade(std::string username, std::string key) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=upgrade"
        "&username=" + url_encode(username) +
        "&key=" + url_encode(key) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());

    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    bxtauth_detail::validate_api_reply(json, get_ownerid());
    load_response_data(json);
}

void api::license(std::string key, std::string code) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=license"
        "&key=" + url_encode(key) +
        "&hwid=" + url_encode(utils::get_hwid()) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    if (!code.empty()) {
        post_data += "&code=" + url_encode(code);
    }

    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    bxtauth_detail::validate_api_reply(json, get_ownerid());
    load_response_data(json);
    if (response.success) {
        if (json.contains("info") && json["info"].is_object()) {
            load_user_data(json["info"]);
        }
        mark_authenticated();
    }
}

void api::check(bool check_paid) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=check"
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    if (check_paid) {
        post_data += "&check_paid=true";
    }

    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    bxtauth_detail::validate_api_reply(json, get_ownerid());
    load_response_data(json);
    if (response.success) {
        refresh_auth_runtime();
    } else {
        reset_auth_runtime();
    }
}

void api::setvar(std::string var, std::string vardata) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=setvar"
        "&var=" + url_encode(var) +
        "&data=" + url_encode(vardata) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
}

std::string api::getvar(std::string var) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=getvar"
        "&var=" + url_encode(var) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    return response.success ? bxtauth_detail::json_text(json, "response") : "";
}

void api::ban(std::string reason) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=ban"
        "&reason=" + url_encode(reason) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
}

std::string api::var(std::string varid) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=var"
        "&varid=" + url_encode(varid) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    return response.success ? bxtauth_detail::json_text(json, "message") : "";
}

void api::log(std::string msg) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=log"
        "&pcuser=" + url_encode(get_pc_user()) +
        "&message=" + url_encode(msg) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    if (raw.empty()) {
        response.success = true;
        response.message = "Logged successfully";
        return;
    }
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
}

bool api::checkblack() {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=checkblacklist"
        "&hwid=" + url_encode(utils::get_hwid()) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    return response.success;
}

std::string api::webhook(std::string id, std::string params, std::string body, std::string contenttype) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=webhook"
        "&webid=" + url_encode(id) +
        "&params=" + url_encode(params) +
        "&body=" + url_encode(body) +
        "&conttype=" + url_encode(contenttype) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    return response.success ? bxtauth_detail::json_text(json, "response") : "";
}

std::vector<unsigned char> api::download(std::string fileid) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=file"
        "&fileid=" + url_encode(fileid) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    if (response.success && json.contains("contents") && json["contents"].is_string()) {
        return hex_to_bytes(json["contents"].get<std::string>());
    }
    return {};
}

void api::chatget(std::string channel) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=chatget"
        "&channel=" + url_encode(channel) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_channel_data(json);
}

bool api::chatsend(std::string message, std::string channel) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=chatsend"
        "&message=" + url_encode(message) +
        "&channel=" + url_encode(channel) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    return response.success;
}

void api::changeUsername(std::string newusername) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=changeUsername"
        "&newUsername=" + url_encode(newusername) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
}

std::string api::fetchonline() {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=fetchOnline"
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    return json.contains("users") ? json["users"].dump() : "";
}

void api::fetchstats() {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=fetchStats"
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    if (response.success && json.contains("appinfo") && json["appinfo"].is_object()) {
        const auto& info = json["appinfo"];
        app_data.numUsers = bxtauth_detail::json_text(info, "numUsers");
        app_data.numOnlineUsers = bxtauth_detail::json_text(info, "numOnlineUsers");
        app_data.numKeys = bxtauth_detail::json_text(info, "numKeys");
        app_data.version = bxtauth_detail::json_text(info, "version");
        app_data.customerPanelLink = bxtauth_detail::json_text(info, "customerPanelLink");
    }
}

void api::forgot(std::string username, std::string email) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=forgot"
        "&username=" + url_encode(username) +
        "&email=" + url_encode(email) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
}

void api::logout() {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=logout"
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    reset_auth_runtime();
}

void api::web_login() {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    response.success = false;
    response.message = "Web login requires local HTTP listener configuration.";
}

void api::button(std::string value) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=button"
        "&button=" + url_encode(value) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    if (!raw.empty()) {
        auto json = nlohmann::json::parse(raw);
        load_response_data(json);
    }
}

nlohmann::json api::email_reply(std::string data) {
    const std::string raw = req(data, get_url());
    auto json = nlohmann::json::parse(raw);
    bxtauth_detail::validate_api_reply(json, get_ownerid());
    load_response_data(json);
    return json;
}

bool api::finish_email_login(const nlohmann::json& data, const std::string& /*email*/) {
    if (data.value("success", false)) {
        if (data.contains("info") && data["info"].is_object()) {
            load_user_data(data["info"]);
        }
        mark_authenticated();
        return true;
    }
    return false;
}

void api::login_email(std::string email, std::string password, std::string code) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    auto data = bxtauth_detail::email_request("loginEmail", email, password, code, sessionid, get_name(), get_ownerid(), utils::get_hwid());
    auto json = email_reply(data);
    finish_email_login(json, email);
}

void api::email_otp_send(std::string email) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    auto data = bxtauth_detail::email_request("emailOTPSend", email, "", "", sessionid, get_name(), get_ownerid(), utils::get_hwid());
    email_reply(data);
}

void api::email_otp_verify(std::string email, std::string code) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    auto data = bxtauth_detail::email_request("emailOTPVerify", email, "", code, sessionid, get_name(), get_ownerid(), utils::get_hwid());
    auto json = email_reply(data);
    finish_email_login(json, email);
}

void api::magic_link_send(std::string email) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    auto data = bxtauth_detail::email_request("magicLinkSend", email, "", "", sessionid, get_name(), get_ownerid(), utils::get_hwid());
    auto json = email_reply(data);
    if (response.success) {
        magic_link_email_ = email;
        magic_link_started_ = std::chrono::steady_clock::now();
    }
}

bool api::magic_link_check() {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    if (magic_link_email_.empty()) return false;
    auto data = bxtauth_detail::email_request("magicLinkCheck", magic_link_email_, "", "", sessionid, get_name(), get_ownerid(), utils::get_hwid());
    auto json = email_reply(data);
    if (bxtauth_detail::magic_link_approved(json)) {
        magic_link_email_.clear();
        return finish_email_login(json, "");
    }
    return false;
}

bool api::magic_link_pending() const {
    return !magic_link_email_.empty();
}

api::Tfa& api::enable2fa(std::string code) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=2faenable"
        "&code=" + url_encode(code) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    if (json.contains("2fa") && json["2fa"].is_object()) {
        tfa.secret = json["2fa"].value("secret_code", "");
        tfa.link = json["2fa"].value("QRCode", "");
    }
    return tfa;
}

api::Tfa& api::disable2fa(std::string code) {
    std::lock_guard<std::recursive_mutex> lock(api_mutex_);
    checkInit();
    std::string post_data =
        "type=2fadisable"
        "&code=" + url_encode(code) +
        "&sessionid=" + url_encode(sessionid) +
        "&name=" + url_encode(get_name()) +
        "&ownerid=" + url_encode(get_ownerid());
    const std::string raw = req(post_data, get_url());
    auto json = nlohmann::json::parse(raw);
    load_response_data(json);
    return tfa;
}

api::Tfa& api::Tfa::handleInput(BXTAuth::api& apiInstance) {
    std::string code;
    std::cout << "\nEnter 2FA Code: ";
    std::cin >> code;
    apiInstance.enable2fa(code);
    return *this;
}

void api::Tfa::QrCode() {
    if (!link.empty()) {
        ShellExecuteA(nullptr, "open", link.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void api::start_ban_monitor(int interval_seconds, bool check_session, std::function<void()> on_ban) {
    stop_ban_monitor();
    ban_monitor_detected_.store(false);
    ban_monitor_running_.store(true);
    ban_monitor_thread_ = std::thread([this, interval_seconds, check_session, on_ban]() {
        const int sleep_sec = interval_seconds < 5 ? 5 : interval_seconds;
        while (ban_monitor_running_.load()) {
            for (int i = 0; i < sleep_sec * 10 && ban_monitor_running_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (!ban_monitor_running_.load()) break;
            try {
                bool banned = checkblack();
                if (!banned && check_session) {
                    check();
                    if (!response.success) banned = true;
                }
                if (banned) {
                    ban_monitor_detected_.store(true);
                    if (on_ban) on_ban();
                    break;
                }
            } catch (...) {
            }
        }
        ban_monitor_running_.store(false);
    });
}

void api::stop_ban_monitor() {
    ban_monitor_running_.store(false);
    if (ban_monitor_thread_.joinable()) {
        ban_monitor_thread_.join();
    }
}

bool api::ban_monitor_running() const { return ban_monitor_running_.load(); }
bool api::ban_monitor_detected() const { return ban_monitor_detected_.load(); }

std::string api::expiry_remaining(const std::string& expiry) {
    const std::time_t exp = utils::string_to_timet(expiry);
    const std::time_t now = std::time(nullptr);
    if (exp <= 0 || exp <= now) return "expired";
    long long rem = static_cast<long long>(exp - now);
    const long long d = rem / 86400; rem %= 86400;
    const long long h = rem / 3600; rem %= 3600;
    const long long m = rem / 60;
    const long long s = rem % 60;
    std::ostringstream oss;
    if (d > 0) oss << d << "d ";
    if (d > 0 || h > 0) oss << h << "h ";
    if (d > 0 || h > 0 || m > 0) oss << m << "m ";
    oss << s << "s";
    return oss.str();
}

void api::init_fail_delay() { Sleep(kInitFailSleepMs); }
void api::bad_input_delay() { Sleep(kBadInputSleepMs); }
void api::close_delay() { Sleep(kCloseSleepMs); }

bool api::lockout_active(const lockout_state& state) {
    return std::chrono::steady_clock::now() < state.locked_until;
}

int api::lockout_remaining_ms(const lockout_state& state) {
    if (!lockout_active(state)) return 0;
    return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
        state.locked_until - std::chrono::steady_clock::now()).count());
}

void api::record_login_fail(lockout_state& state, int max_attempts, int lock_seconds) {
    if (lockout_active(state)) return;
    ++state.fails;
    if (state.fails >= max_attempts) {
        state.fails = 0;
        state.locked_until = std::chrono::steady_clock::now() + std::chrono::seconds(lock_seconds);
    }
}

void api::reset_lockout(lockout_state& state) {
    state.fails = 0;
    state.locked_until = std::chrono::steady_clock::time_point{};
}

} // namespace BXTAuth
