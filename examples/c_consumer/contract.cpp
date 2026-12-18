// An independent C++17 caller. Checks stay active even when NDEBUG is set.
#include <caisson.h>
#include <array>
#include <cstdio>
#include <string>

#define CHECK(condition) do { if (!(condition)) { \
    std::fprintf(stderr, "contract failure at line %d: %s\n", __LINE__, #condition); \
    return 1; \
} } while (false)

static std::string hex(const uint8_t *p, size_t count) {
    const char digits[] = "0123456789abcdef";
    std::string result;
    for (size_t i = 0; i < count; ++i) {
        result += digits[p[i] >> 4];
        result += digits[p[i] & 15];
    }
    return result;
}

int main() {
    static_assert(sizeof(caisson_status_t) == 4);
    static_assert(CAISSON_ABI_VERSION == 1 && CAISSON_V1_BLOB_ID_SIZE == 32);
    static_assert(CAISSON_V1_BLOB_PATH_SIZE == 75 && CAISSON_V1_DIGEST_SIZE == 32);
    static_assert(CAISSON_V1_XWING_PUBLIC_KEY_SIZE == 1216);
    static_assert(CAISSON_OK == 0 && CAISSON_INVALID_ARGUMENT == 1 &&
                  CAISSON_BUFFER_TOO_SMALL == 2 && CAISSON_OVERLAP == 3 && CAISSON_INVALID_KEY == 4);
    CHECK(caisson_abi_version() == 1);

    // Fixed vectors, including the two distinct namespaces for identical input.
    const uint8_t blob[] = {'a', 'b', 'c'};
    std::array<uint8_t, 33> result;
    result.fill(0xa5);
    CHECK(caisson_v1_blob_id(nullptr, 0, result.data(), result.size()) == CAISSON_OK);
    CHECK(hex(result.data(), 32) == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
    CHECK(caisson_v1_bundle_digest(blob, sizeof blob, result.data(), result.size()) == CAISSON_OK);
    CHECK(hex(result.data(), 32) == "9d90a2bb06387f5970aef7083bb2b2aed32ec01a7ca5c2b3e8428b8bef1b8c74");
    CHECK(result.back() == 0xa5);

    // Encoding fixture only. A canonical ML-KEM encoding and the X25519 base point.
    std::array<uint8_t, CAISSON_V1_XWING_PUBLIC_KEY_SIZE> key{};
    key[1184] = 9;
    CHECK(caisson_v1_xwing_fingerprint(key.data(), key.size(), result.data(), 32) == CAISSON_OK);
    CHECK(hex(result.data(), 32) == "9a4f97b01eea0c7c9d89133d31dfad75949b517f23afd8803d8ae58799f43489");
    CHECK(result.back() == 0xa5);

    const auto saved = result;
    key[1184] = 0;
    CHECK(caisson_v1_xwing_fingerprint(key.data(), key.size(), result.data(), 32) == CAISSON_INVALID_KEY);
    CHECK(caisson_v1_xwing_fingerprint(key.data(), key.size()-1, result.data(), 32) == CAISSON_INVALID_ARGUMENT);
    CHECK(caisson_v1_blob_id(nullptr, 1, result.data(), 32) == CAISSON_INVALID_ARGUMENT);
    CHECK(caisson_v1_blob_id(blob, SIZE_MAX, result.data(), 32) == CAISSON_INVALID_ARGUMENT);
    CHECK(caisson_v1_blob_id(blob, sizeof blob, nullptr, 32) == CAISSON_INVALID_ARGUMENT);
    CHECK(caisson_v1_bundle_digest(blob, sizeof blob, result.data(), SIZE_MAX) == CAISSON_INVALID_ARGUMENT);
    CHECK(caisson_v1_blob_id(blob, sizeof blob, result.data(), 31) == CAISSON_BUFFER_TOO_SMALL);
    CHECK(caisson_v1_bundle_digest(blob, sizeof blob, result.data(), 0) == CAISSON_BUFFER_TOO_SMALL);
    CHECK(caisson_v1_blob_id(result.data(), 2, result.data()+1, 32) == CAISSON_OVERLAP);
    CHECK(caisson_v1_bundle_digest(result.data()+31, 2, result.data(), 32) == CAISSON_OVERLAP);
    CHECK(result == saved);

    std::array<char, 76> path;
    path.fill('!');
    const auto before = path;
    CHECK(caisson_v1_blob_path(result.data(), 31, path.data(), 75) == CAISSON_INVALID_ARGUMENT);
    CHECK(caisson_v1_blob_path(result.data(), 32, path.data(), 74) == CAISSON_BUFFER_TOO_SMALL);
    CHECK(caisson_v1_blob_path(reinterpret_cast<uint8_t *>(path.data()), 32,
                               path.data(), 75) == CAISSON_OVERLAP);
    CHECK(path == before);
    CHECK(caisson_v1_blob_path(result.data(), 32, path.data(), path.size()) == CAISSON_OK);
    CHECK(path[74] == '\0' && path[75] == '!');
    CHECK(std::string(path.data()) == "blobs/" + hex(result.data(), 32) + ".age");
    CHECK(result == saved);
    // Adjacent input and output are allowed, including an unaligned output.
    CHECK(caisson_v1_blob_id(result.data(), 1, result.data()+1, 32) == CAISSON_OK);
    CHECK(result[0] == saved[0]);
    std::puts("C++ contract passed");
    return 0;
}
