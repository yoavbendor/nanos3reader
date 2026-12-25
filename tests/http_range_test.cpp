// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Yoav Bendor
//
// HttpRangeSource (http_range.h) against a server this test runs on a local port: which URIs are http, a 206
// used for the range asked for, a 200 cut to the slice (never taken from byte 0), read_at's exact-size rule, an
// HTML page sent for a .pdf refused, a file:// URL refused, and a refused connection named. nanolance's
// bindings/python/tests/test_blob_http.py covers the cache, retries and request limits through a dataset.

#include "nanos3reader/http_range.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

void require(bool ok, const std::string& message) {
    if (!ok) {
        std::cerr << "FAIL: " << message << "\n";
        std::exit(1);
    }
}

namespace io = nanos3reader;

std::string payload() {
    std::string data(100000, '\0');
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<char>((i * 7U + 3U) % 256U);
    }
    return data;
}

// The answer to one request line and its Range header ("" when none).
std::string answer(const std::string& path, const std::string& range, const std::string& data) {
    auto reply = [](const std::string& status, const std::string& headers, const std::string& body) {
        return "HTTP/1.0 " + status + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n" + headers +
               "Connection: close\r\n\r\n" + body;
    };
    if (path == "/busy-hour") {
        return reply("429 Too Many Requests", "Retry-After: 3600\r\n", "");
    }
    if (path == "/busy-until-2100") {
        return reply("503 Service Unavailable", "Retry-After: Fri, 31 Dec 2100 23:59:59 GMT\r\n", "");
    }
    if (path == "/report.pdf") {
        return reply("200 OK", "Content-Type: text/html\r\n", "<html>Please sign in</html>");
    }
    if (path == "/whole.bin" || range.empty()) {
        return reply("200 OK", "Accept-Ranges: bytes\r\n", data);  // claims ranges, sends everything
    }
    unsigned long long first = 0;
    unsigned long long last = 0;
    if (std::sscanf(range.c_str(), "bytes=%llu-%llu", &first, &last) != 2 || first >= data.size()) {
        return reply("416 Range Not Satisfiable", "", "");
    }
    last = std::min<unsigned long long>(last, data.size() - 1U);
    const std::string body = data.substr(first, last - first + 1U);
    return reply("206 Partial Content",
                 "Content-Range: bytes " + std::to_string(first) + "-" + std::to_string(last) + "/" +
                     std::to_string(data.size()) + "\r\n",
                 body);
}

// Reads one request's head and answers it.
void serve_one(int client, const std::string& data) {
    std::string head;
    char buffer[4096];
    while (head.find("\r\n\r\n") == std::string::npos) {
        const ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
        if (n <= 0) {
            return;
        }
        head.append(buffer, static_cast<std::size_t>(n));
    }
    const std::string path = head.substr(head.find(' ') + 1, head.find(' ', head.find(' ') + 1) - head.find(' ') - 1);
    std::string range;
    const auto at = head.find("\r\nRange: ");
    if (at != std::string::npos) {
        range = head.substr(at + 9, head.find("\r\n", at + 2) - at - 9);
    }
    const std::string reply = answer(path, range, data);
    std::size_t sent = 0;
    while (sent < reply.size()) {
        const ssize_t n = ::send(client, reply.data() + sent, reply.size() - sent, 0);
        if (n <= 0) {
            return;
        }
        sent += static_cast<std::size_t>(n);
    }
}

struct Server {
    int fd = -1;
    int port = 0;
    std::atomic<bool> stop{false};
    std::thread thread;

    explicit Server(const std::string& data) {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        require(fd >= 0, "open a socket");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "bind a local port");
        socklen_t len = sizeof(addr);
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
        require(::listen(fd, 16) == 0, "listen");
        thread = std::thread([this, data] {
            while (!stop) {
                const int client = ::accept(fd, nullptr, nullptr);
                if (client < 0) {
                    return;
                }
                serve_one(client, data);
                ::close(client);
            }
        });
    }
    ~Server() {
        stop = true;
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
        thread.join();
    }
    std::string url(const std::string& path) const { return "http://127.0.0.1:" + std::to_string(port) + path; }
};

std::string read(io::HttpRangeSource& object, std::uint64_t offset, std::size_t n) {
    std::string out(n, '\0');
    std::size_t got = 0;
    std::string error;
    require(object.read_some(offset, n, reinterpret_cast<std::uint8_t*>(out.data()), got, error), "read: " + error);
    out.resize(got);
    return out;
}

void check_schemes() {
    require(io::is_http_uri("http://a/b") && io::is_http_uri("HTTPS://a/b"), "http and https, any case");
    require(!io::is_http_uri("file:///a") && !io::is_http_uri("s3://b/k") && !io::is_http_uri("httpx://a"),
            "other schemes are not http");
}

void check_reads(const Server& server, const std::string& data) {
    std::string error;
    auto ranged = io::HttpRangeSource::open(server.url("/blob.bin"), error);
    require(ranged != nullptr, "open a ranged object: " + error);
    require(ranged->size() == data.size(), "the size from Content-Range");
    require(read(*ranged, 5, 10) == data.substr(5, 10), "a range");
    require(read(*ranged, data.size() - 4, 100) == data.substr(data.size() - 4), "a read clipped at the end");
    std::vector<std::uint8_t> exact(8);
    require(ranged->read_at(data.size() - 8, 8, exact.data(), error) &&
                std::string(exact.begin(), exact.end()) == data.substr(data.size() - 8),
            "read_at: exactly the bytes asked for");
    require(!ranged->read_at(data.size() - 4, 8, exact.data(), error) && error.find("past the end") != std::string::npos,
            "read_at past the end fails: " + error);

    auto whole = io::HttpRangeSource::open(server.url("/whole.bin"), error);
    require(whole != nullptr, "open an object whose server ignores ranges: " + error);
    require(read(*whole, 1000, 16) == data.substr(1000, 16), "a 200 is cut to the slice, not taken from byte 0");
}

// A Retry-After longer than NANOS3READER_HTTP_MAX_WAIT (600 s) fails at once, naming the wait asked for, instead
// of trying again early; an HTTP date is read as the time until it.
void check_long_waits(const Server& server) {
    for (const char* path : {"/busy-hour", "/busy-until-2100"}) {
        std::string error;
        const auto start = std::chrono::steady_clock::now();
        require(io::HttpRangeSource::open(server.url(path), error) == nullptr &&
                    error.find("the server asks to wait") != std::string::npos &&
                    error.find("NANOS3READER_HTTP_MAX_WAIT (600 s)") != std::string::npos,
                std::string("a long Retry-After is named: ") + error);
        require(std::chrono::steady_clock::now() - start < std::chrono::seconds(5), "and fails without waiting");
    }
    std::string error;
    require(io::HttpRangeSource::open(server.url("/busy-hour"), error) == nullptr &&
                error.find("wait 3600 s") != std::string::npos,
            "the wait in seconds: " + error);
}

void check_refusals(const Server& server) {
    std::string error;
    require(io::HttpRangeSource::open(server.url("/report.pdf"), error) == nullptr &&
                error.find("sent an HTML page") != std::string::npos,
            "an HTML page for a .pdf is refused: " + error);
    error.clear();
    require(io::HttpRangeSource::open("file:///etc/hostname", error) == nullptr && !error.empty(),
            "a file:// URL is not read by the http reader");
    error.clear();
    require(io::HttpRangeSource::open("http://127.0.0.1:1/x", error) == nullptr &&
                error.find("HTTP request failed") != std::string::npos,
            "a refused connection is named: " + error);
}

}  // namespace

int main() {
    ::setenv("NO_PROXY", "127.0.0.1", 1);  // the local server, never through a proxy
    ::setenv("no_proxy", "127.0.0.1", 1);
    check_schemes();
    const std::string data = payload();
    Server server(data);
    check_reads(server, data);
    check_refusals(server);
    check_long_waits(server);
    std::cout << "http_range: OK\n";
    return 0;
}
