// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Yoav Bendor

// A RangeSource over one object behind an http:// or https:// URL: plain HTTP range GETs, no signing. For
// objects that are not in a bucket: a file on a web server, a CDN, a public dataset host.

#ifndef NANOS3READER_HTTP_RANGE_H
#define NANOS3READER_HTTP_RANGE_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "nanos3reader/range.hpp"

namespace nanos3reader {

// True for an http:// or https:// URI (the scheme compared without regard to case).
bool is_http_uri(const std::string& uri);

namespace detail {
struct HttpResponse;  // one answer (defined in http_range.cpp)
}  // namespace detail

// One object behind an http:// or https:// URL, read with range GETs.
//
// - open() sends one `Range: bytes=0-…` GET for the first 1 MiB, with no HEAD. The answer gives the size: the
//   total of a 206's Content-Range, or the body of a 200.
// - A 206 is used only when its Content-Range is the range asked for. A 200 is the whole object (the server
//   ignored the range, whatever Accept-Ranges said), so the slice is cut out of it here.
// - An object fetched whole is kept in a process-wide cache shared by every thread, so many reads of one page
//   cost one download. NANOS3READER_HTTP_CACHE_MB is its size, 64 by default; 0 turns it off. Two threads
//   opening the same URL wait for one download.
// - A read of a larger object outside the buffered window fetches one window of at least 4 MiB.
// - 429 and 503 answers are retried after Retry-After (seconds or an HTTP date), or with a growing backoff
//   (1, 2, 4, 8, 16 s) when there is none. NANOS3READER_HTTP_RETRIES (5 by default) sets the number of retries.
//   A Retry-After longer than NANOS3READER_HTTP_MAX_WAIT seconds (600 by default) is not cut short: the read
//   fails at once, naming the wait the server asked for.
// - NANOS3READER_HTTP_MAX_CONNECTIONS limits requests in flight across threads (4 by default).
// - NANOS3READER_HTTP_USER_AGENT replaces the User-Agent. Some servers (Wikimedia among them) throttle clients
//   without a descriptive one.
// - An HTML answer for a URL whose path names another kind of file (.pdf, .png, ...) is refused: a login,
//   consent or error page sent with 200. NANOS3READER_HTTP_ALLOW_HTML=1 reads it anyway.
// - If the size changes between answers, the read fails instead of returning bytes of another version.
// - Only http and https are followed, redirects included. Proxies come from the usual variables (https_proxy,
//   no_proxy); CA certificates are found as for S3 (README "Prebuilt static binaries & CA certificates").
//
// One source is not thread-safe: use one per thread (the cache and the request limit are shared).
class HttpRangeSource final : public RangeSource {
public:
    // Nullptr and `error` (naming the URL) when the first request fails.
    static std::unique_ptr<HttpRangeSource> open(const std::string& url, std::string& error);
    ~HttpRangeSource() override;
    HttpRangeSource(const HttpRangeSource&) = delete;
    HttpRangeSource& operator=(const HttpRangeSource&) = delete;

    std::uint64_t size() const override { return size_; }
    // Exactly `n` bytes at `offset`; false and `error` when the object ends first or a request fails.
    bool read_at(std::uint64_t offset, std::uint64_t n, std::uint8_t* dst, std::string& error) override;
    // Up to `n` bytes at `offset` (fewer only at the end of the object) into `dst`; `got` is how many.
    bool read_some(std::uint64_t offset, std::size_t n, std::uint8_t* dst, std::size_t& got, std::string& error);
    // The source keeps its own window of at least 4 MiB, so a BlockCachedSource around it gains nothing.
    std::uint64_t small_read_block() const override { return 0; }
    std::uint64_t footer_read_size() const override { return std::uint64_t{64} << 10U; }
    const std::string& url() const { return url_; }

private:
    HttpRangeSource() = default;
    bool fill(std::uint64_t offset, std::size_t n, std::string& error);
    bool accept(detail::HttpResponse& response, std::uint64_t offset, std::string& error);
    bool accept_whole(detail::HttpResponse& response, std::string& error);
    bool accept_range(detail::HttpResponse& response, std::uint64_t offset, std::string& error);
    bool check_size(std::uint64_t total, std::string& error);

    std::string url_;
    std::uint64_t size_ = 0;
    bool size_known_ = false;
    std::shared_ptr<const std::vector<std::uint8_t>> window_;
    std::uint64_t window_start_ = 0;
};

}  // namespace nanos3reader

#endif  // NANOS3READER_HTTP_RANGE_H
