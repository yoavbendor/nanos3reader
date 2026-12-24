// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Yoav Bendor

// Internal: the libcurl set-up the S3 reader and the http(s) range source share (defined in s3_reader.cpp), so
// both find the CA certificates the same way. Not installed.

#ifndef NANOS3READER_CURL_SHARED_HPP
#define NANOS3READER_CURL_SHARED_HPP

#include <string>

#include <curl/curl.h>

namespace nanos3reader {
namespace curlshared {

// curl_global_init, once per process.
void global_init();
// Point `h` at the CA certificates (AWS_CA_BUNDLE, CURL_CA_BUNDLE, SSL_CERT_FILE, SSL_CERT_DIR, the system
// bundle, then the bundle compiled in: README "Prebuilt static binaries & CA certificates").
void apply_tls(CURL* h);
// libcurl's message for `rc`, naming where the CA certificates came from when verification failed.
std::string error_text(CURLcode rc);

}  // namespace curlshared
}  // namespace nanos3reader

#endif  // NANOS3READER_CURL_SHARED_HPP
