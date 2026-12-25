// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Yoav Bendor

#include "nanos3reader/http_range.h"

#include "curl_shared.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <limits>
#include <list>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <utility>

// Range reads over http:// and https:// (http_range.h). Rules: trust the status and Content-Range, not
// Accept-Ranges; keep whole objects in one shared cache; retry 429/503 politely and keep few requests in flight.

namespace nanos3reader {

using Bytes = std::vector<std::uint8_t>;

namespace detail {
struct HttpResponse {
    long status = 0;
    std::string content_range;
    std::string retry_after;
    std::string content_type;  // lower case, without parameters ("text/html")
    Bytes body;
};
}  // namespace detail

using detail::HttpResponse;

namespace {

constexpr std::size_t kFirstRequestBytes = 1U * 1024U * 1024U;
constexpr std::size_t kReadAheadBytes = 4U * 1024U * 1024U;
constexpr std::size_t kMaxWholeBytes = 256U * 1024U * 1024U;  // a 200 larger than this is refused
constexpr std::uint64_t kUnknownTotal = std::numeric_limits<std::uint64_t>::max();
constexpr long kConnectTimeoutSeconds = 30;
constexpr long kLowSpeedSeconds = 60;  // abort a transfer that stays under 1 byte/s this long
constexpr std::size_t kDefaultMaxWaitSeconds = 600;  // the longest Retry-After waited for (NANOS3READER_HTTP_MAX_WAIT)
constexpr const char* kDefaultUserAgent = "nanos3reader/0.7 (libcurl)";

std::size_t env_size(const char* name, std::size_t fallback) {
    const char* value = std::getenv(name);
    if (value == nullptr || value[0] == '\0') {
        return fallback;
    }
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(value, &end, 10);
    return end != nullptr && *end == '\0' ? static_cast<std::size_t>(parsed) : fallback;
}

// --- Requests in flight, across threads ---------------------------------------------------------------

class RequestSlots {
public:
    void acquire() {
        std::unique_lock<std::mutex> lock(mutex_);
        const std::size_t limit = std::max<std::size_t>(1U, env_size("NANOS3READER_HTTP_MAX_CONNECTIONS", 4U));
        ready_.wait(lock, [&] { return active_ < limit; });
        ++active_;
    }
    void release() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            --active_;
        }
        ready_.notify_one();
    }

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::size_t active_ = 0;
};

RequestSlots& request_slots() {
    static RequestSlots* slots = new RequestSlots();  // leaked: usable from any thread until exit
    return *slots;
}

struct Slot {
    Slot() { request_slots().acquire(); }
    ~Slot() { request_slots().release(); }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;
};

// --- Whole objects, shared by every thread -----------------------------------------------------------

class BodyCache {
public:
    std::shared_ptr<const Bytes> get(const std::string& url) {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = index_.find(url);
        if (it == index_.end()) {
            return nullptr;
        }
        order_.splice(order_.begin(), order_, it->second);
        return it->second->second;
    }
    void put(const std::string& url, std::shared_ptr<const Bytes> body) {
        const std::size_t budget = env_size("NANOS3READER_HTTP_CACHE_MB", 64U) * 1024U * 1024U;
        std::lock_guard<std::mutex> lock(mutex_);
        if (body->size() > budget || index_.count(url) != 0U) {
            return;
        }
        order_.emplace_front(url, std::move(body));
        index_[url] = order_.begin();
        bytes_ += order_.front().second->size();
        while (bytes_ > budget) {
            bytes_ -= order_.back().second->size();
            index_.erase(order_.back().first);
            order_.pop_back();
        }
    }

private:
    using Entry = std::pair<std::string, std::shared_ptr<const Bytes>>;
    std::mutex mutex_;
    std::list<Entry> order_;  // most recently used first
    std::unordered_map<std::string, std::list<Entry>::iterator> index_;
    std::size_t bytes_ = 0;
};

BodyCache& body_cache() {
    static BodyCache* cache = new BodyCache();  // leaked, as above
    return *cache;
}

// Opening one URL from several threads at once downloads it once: the others wait on its stripe and then
// find it in the cache.
std::mutex& url_lock(const std::string& url) {
    static std::array<std::mutex, 64> stripes;
    return stripes[std::hash<std::string>{}(url) % stripes.size()];
}

// --- One request ------------------------------------------------------------------------------------

struct EasyHandle {
    CURL* h = curl_easy_init();
    ~EasyHandle() {
        if (h != nullptr) {
            curl_easy_cleanup(h);
        }
    }
};

void apply_common(CURL* h, const std::string& url) {
    curl_easy_setopt(h, CURLOPT_URL, url.c_str());
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(h, CURLOPT_MAXREDIRS, 10L);
    // The URI comes out of the file being read: never let it, or a redirect, reach file:// or another protocol.
#if LIBCURL_VERSION_NUM >= 0x075500  // CURLOPT_PROTOCOLS_STR: curl 7.85.0
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(h, CURLOPT_PROTOCOLS, static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS));
    curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS, static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    // Some servers (Wikimedia among them) throttle clients with no descriptive User-Agent; it can be replaced.
    const char* agent = std::getenv("NANOS3READER_HTTP_USER_AGENT");
    curl_easy_setopt(h, CURLOPT_USERAGENT,
                     agent != nullptr && agent[0] != '\0' ? agent : kDefaultUserAgent);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, kConnectTimeoutSeconds);
    curl_easy_setopt(h, CURLOPT_LOW_SPEED_LIMIT, 1L);
    curl_easy_setopt(h, CURLOPT_LOW_SPEED_TIME, kLowSpeedSeconds);
    curlshared::apply_tls(h);
}

std::size_t write_body(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
    auto* body = static_cast<Bytes*>(userdata);
    const std::size_t n = size * nmemb;
    if (body->size() + n > kMaxWholeBytes) {
        return 0;  // stops the transfer with CURLE_WRITE_ERROR
    }
    body->insert(body->end(), ptr, ptr + n);
    return n;
}

// Keeps the value of the Content-Range and Retry-After headers. A redirect's headers come first; a later
// answer's replace them, and a new status line clears them.
std::size_t write_header(char* buffer, std::size_t size, std::size_t nitems, void* userdata) {
    auto* response = static_cast<HttpResponse*>(userdata);
    const std::string line(buffer, size * nitems);
    if (line.rfind("HTTP/", 0) == 0) {
        response->content_range.clear();
        response->retry_after.clear();
        response->content_type.clear();
    }
    const auto colon = line.find(':');
    if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
        std::string value = line.substr(colon + 1);
        value.erase(0, value.find_first_not_of(" \t"));
        value.erase(value.find_last_not_of(" \t\r\n") + 1);
        if (name == "content-range") {
            response->content_range = value;
        } else if (name == "retry-after") {
            response->retry_after = value;
        } else if (name == "content-type") {
            value = value.substr(0, value.find(';'));
            value.erase(value.find_last_not_of(" \t") + 1);
            std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return std::tolower(c); });
            response->content_type = value;
        }
    }
    return size * nitems;
}

bool perform_once(const std::string& url, const std::string& range, HttpResponse& response, std::string& error) {
    EasyHandle e;
    if (e.h == nullptr) {
        error = "cannot start an HTTP request";
        return false;
    }
    response = HttpResponse{};
    char detail[CURL_ERROR_SIZE] = {0};
    apply_common(e.h, url);
    curl_easy_setopt(e.h, CURLOPT_ERRORBUFFER, detail);
    curl_easy_setopt(e.h, CURLOPT_RANGE, range.c_str());
    curl_easy_setopt(e.h, CURLOPT_WRITEFUNCTION, write_body);
    curl_easy_setopt(e.h, CURLOPT_WRITEDATA, &response.body);
    curl_easy_setopt(e.h, CURLOPT_HEADERFUNCTION, write_header);
    curl_easy_setopt(e.h, CURLOPT_HEADERDATA, &response);
    const CURLcode rc = curl_easy_perform(e.h);
    curl_easy_getinfo(e.h, CURLINFO_RESPONSE_CODE, &response.status);
    if (rc == CURLE_WRITE_ERROR) {
        error = "more than " + std::to_string(kMaxWholeBytes >> 20U) + " MiB in one answer from " + url;
        return false;
    }
    if (rc != CURLE_OK) {
        error = std::string("HTTP request failed: ") + (detail[0] != '\0' ? std::string(detail) : curlshared::error_text(rc));
        return false;
    }
    return true;
}

// The wait a Retry-After asks for, in seconds: a number of seconds, or an HTTP date (the time until it, 0 when
// it has passed). -1 when there is none or it cannot be read.
long long retry_after_seconds(const std::string& value) {
    if (value.empty()) {
        return -1;
    }
    if (std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
        return value.size() > 12 ? std::numeric_limits<long long>::max() : std::atoll(value.c_str());
    }
    const time_t when = curl_getdate(value.c_str(), nullptr);
    if (when == -1) {
        return -1;
    }
    const time_t now = std::time(nullptr);
    return when > now ? static_cast<long long>(when - now) : 0;
}

// How long to wait before the next try: what Retry-After asks for, else 1, 2, 4, 8, 16 s.
std::chrono::milliseconds retry_delay(long long asked, int attempt) {
    return asked >= 0 ? std::chrono::milliseconds(asked * 1000) : std::chrono::milliseconds(1000L << std::min(attempt, 4));
}

// One GET of bytes [first, last], waiting for a request slot, and retried on 429 and 503.
bool perform(const std::string& url, std::uint64_t first, std::uint64_t last, HttpResponse& response,
             std::string& error) {
    const std::string range = std::to_string(first) + "-" + std::to_string(last);
    const int retries = static_cast<int>(env_size("NANOS3READER_HTTP_RETRIES", 5U));
    for (int attempt = 0;; ++attempt) {
        {
            Slot slot;
            if (!perform_once(url, range, response, error)) {
                return false;
            }
        }
        if ((response.status != 429 && response.status != 503) || attempt >= retries) {
            break;
        }
        // A wait longer than the limit is not cut short (the server would refuse the early try again): the read
        // fails now and says how long the server asked for.
        const long long asked = retry_after_seconds(response.retry_after);
        const auto limit = static_cast<long long>(env_size("NANOS3READER_HTTP_MAX_WAIT", kDefaultMaxWaitSeconds));
        if (asked > limit) {
            error = "HTTP " + std::to_string(response.status) + " for " + url + ": the server asks to wait " +
                    std::to_string(asked) + " s (Retry-After: " + response.retry_after + "), more than " +
                    "NANOS3READER_HTTP_MAX_WAIT (" + std::to_string(limit) + " s)";
            return false;
        }
        std::this_thread::sleep_for(retry_delay(asked, attempt));
    }
    if (response.status == 429 || response.status == 503) {
        error = "HTTP " + std::to_string(response.status) + " for " + url + " after " +
                std::to_string(retries + 1) + " tries (the server asks for fewer requests)";
        return false;
    }
    return true;
}

// "bytes a-b/total" (total "*" when unknown). False when it is not that shape.
bool parse_content_range(const std::string& text, std::uint64_t& a, std::uint64_t& b, std::uint64_t& total) {
    unsigned long long first = 0;
    unsigned long long last = 0;
    char rest[32] = {0};
    if (std::sscanf(text.c_str(), "bytes %llu-%llu/%31s", &first, &last, rest) != 3 || last < first) {
        return false;
    }
    a = first;
    b = last;
    if (std::strcmp(rest, "*") == 0) {
        total = kUnknownTotal;
        return true;
    }
    char* end = nullptr;
    total = std::strtoull(rest, &end, 10);
    return end != nullptr && *end == '\0' && total > last;
}

// The extension of the last segment of the URL's path ("pdf" for https://h/a/b.pdf?x=1), lower case; empty
// when the segment has none.
std::string path_extension(const std::string& url) {
    const auto scheme_end = url.find("://");
    const auto path_start = url.find('/', scheme_end == std::string::npos ? 0 : scheme_end + 3);
    if (path_start == std::string::npos) {
        return {};
    }
    std::string path = url.substr(path_start, url.find_first_of("?#", path_start) - path_start);
    path = path.substr(path.rfind('/') + 1);
    const auto dot = path.rfind('.');
    std::string ext = dot == std::string::npos ? std::string() : path.substr(dot + 1);
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return std::tolower(c); });
    return ext;
}

// A web page sent where a file was asked for: a 200 or 206 whose Content-Type is HTML, for a URL whose path
// names a file that is not a page (.pdf, .png, ...). That is a login, consent, bot-check or error page served
// with 200, and its bytes would otherwise be returned as the blob. A path with no extension or a page
// extension may be HTML. NANOS3READER_HTTP_ALLOW_HTML=1 turns the check off.
bool html_instead_of_file(const std::string& url, const HttpResponse& response, std::string& error) {
    if (response.content_type != "text/html" && response.content_type != "application/xhtml+xml") {
        return false;
    }
    const char* allow = std::getenv("NANOS3READER_HTTP_ALLOW_HTML");
    if (allow != nullptr && std::strcmp(allow, "1") == 0) {
        return false;
    }
    static const std::array<const char*, 11> kPages = {"",    "html", "htm", "xhtml", "shtml", "php",
                                                         "asp", "aspx", "jsp", "cgi",   "pl"};
    const std::string ext = path_extension(url);
    if (std::any_of(kPages.begin(), kPages.end(), [&ext](const char* page) { return ext == page; })) {
        return false;
    }
    error = "expected a ." + ext + " file but the server sent an HTML page (Content-Type " + response.content_type +
            ", HTTP " + std::to_string(response.status) + "): a login, consent or error page? " + url +
            " (NANOS3READER_HTTP_ALLOW_HTML=1 reads it anyway)";
    return true;
}

}  // namespace

bool is_http_uri(const std::string& uri) {
    auto starts = [&uri](const char* prefix) {
        const std::size_t n = std::strlen(prefix);
        return uri.size() >= n && std::equal(prefix, prefix + n, uri.begin(), [](char a, char b) {
                   return a == std::tolower(static_cast<unsigned char>(b));
               });
    };
    return starts("http://") || starts("https://");
}

std::unique_ptr<HttpRangeSource> HttpRangeSource::open(const std::string& url, std::string& error) {
    curlshared::global_init();
    auto object = std::unique_ptr<HttpRangeSource>(new HttpRangeSource());
    object->url_ = url;
    auto use_cached = [&object](std::shared_ptr<const Bytes> body) {
        object->size_ = body->size();
        object->size_known_ = true;
        object->window_ = std::move(body);
        return std::move(object);
    };
    if (auto body = body_cache().get(url)) {
        return use_cached(std::move(body));
    }
    std::lock_guard<std::mutex> lock(url_lock(url));
    if (auto body = body_cache().get(url)) {
        return use_cached(std::move(body));  // another thread fetched it while this one waited
    }
    HttpResponse response;
    if (!perform(url, 0, kFirstRequestBytes - 1U, response, error) || !object->accept(response, 0, error)) {
        return nullptr;
    }
    return object;
}

bool HttpRangeSource::check_size(const std::uint64_t total, std::string& error) {
    if (size_known_ && total != size_) {
        error = url_ + " changed while it was read: " + std::to_string(size_) + " bytes, now " +
                std::to_string(total);
        return false;
    }
    size_ = total;
    size_known_ = true;
    return true;
}

// A 200: the whole object, whatever range was asked for. The slice is cut out of it by read_at.
bool HttpRangeSource::accept_whole(HttpResponse& response, std::string& error) {
    if (!check_size(response.body.size(), error)) {
        return false;
    }
    auto body = std::make_shared<const Bytes>(std::move(response.body));
    body_cache().put(url_, body);
    window_ = std::move(body);
    window_start_ = 0;
    return true;
}

bool HttpRangeSource::accept(HttpResponse& response, const std::uint64_t offset, std::string& error) {
    if ((response.status == 200 || response.status == 206) && html_instead_of_file(url_, response, error)) {
        return false;
    }
    if (response.status == 200 || (response.status == 416 && offset == 0U && response.content_range == "bytes */0")) {
        if (response.status == 416) {
            response.body.clear();  // 416 "bytes */0": an empty object (the body is an error page, if any)
        }
        return accept_whole(response, error);
    }
    if (response.status != 206) {
        error = "HTTP " + std::to_string(response.status) + " for " + url_;
        return false;
    }
    return accept_range(response, offset, error);
}

// A 206: used only when its Content-Range is the range asked for, and the object's size has not changed.
bool HttpRangeSource::accept_range(HttpResponse& response, const std::uint64_t offset, std::string& error) {
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    std::uint64_t total = 0;
    if (!parse_content_range(response.content_range, a, b, total)) {
        error = "HTTP 206 without a usable Content-Range (\"" + response.content_range + "\") from " + url_;
        return false;
    }
    if (a != offset || b - a + 1U != response.body.size()) {
        error = "the server sent bytes " + std::to_string(a) + "-" + std::to_string(b) + " (" +
                std::to_string(response.body.size()) + " bytes) for a range from " + std::to_string(offset) +
                " of " + url_;
        return false;
    }
    if (total == kUnknownTotal && !size_known_) {
        error = "the server gave no object size for " + url_;
        return false;
    }
    if (total != kUnknownTotal && !check_size(total, error)) {
        return false;
    }
    auto body = std::make_shared<const Bytes>(std::move(response.body));
    if (a == 0U && body->size() == size_) {
        body_cache().put(url_, body);  // the range held the whole object
    }
    window_ = std::move(body);
    window_start_ = a;
    return true;
}

bool HttpRangeSource::fill(const std::uint64_t offset, const std::size_t n, std::string& error) {
    const std::uint64_t want = std::min<std::uint64_t>(std::max(n, kReadAheadBytes), size_ - offset);
    HttpResponse response;
    return perform(url_, offset, offset + want - 1U, response, error) && accept(response, offset, error);
}

bool HttpRangeSource::read_some(const std::uint64_t offset, const std::size_t n, std::uint8_t* dst, std::size_t& got,
                         std::string& error) {
    got = 0;
    if (offset >= size_ || n == 0U) {
        return true;
    }
    const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(n, size_ - offset));
    auto inside = [&] {
        return window_ && offset >= window_start_ && offset - window_start_ + take <= window_->size();
    };
    if (!inside() && (!fill(offset, take, error))) {
        return false;
    }
    if (!inside()) {
        error = "short HTTP answer: the server sent less than the " + std::to_string(take) + " bytes asked for from " +
                url_;
        return false;
    }
    std::memcpy(dst, window_->data() + (offset - window_start_), take);
    got = take;
    return true;
}

HttpRangeSource::~HttpRangeSource() = default;

bool HttpRangeSource::read_at(const std::uint64_t offset, const std::uint64_t n, std::uint8_t* dst,
                              std::string& error) {
    if (offset > size_ || n > size_ - offset) {
        error = "read past the end of " + url_ + ": " + std::to_string(n) + " bytes at " + std::to_string(offset) +
                " of " + std::to_string(size_);
        return false;
    }
    std::size_t got = 0;
    return read_some(offset, static_cast<std::size_t>(n), dst, got, error);
}

}  // namespace nanos3reader
