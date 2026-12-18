/* Build with a system C11 compiler and only the installed Caisson artifacts. */
#include <caisson.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    /* A reproducible input for the example. In an app, use the sealed bytes. */
    const uint8_t blob[] = {'a', 'b', 'c'};
    uint8_t id[CAISSON_V1_BLOB_ID_SIZE];
    char path[CAISSON_V1_BLOB_PATH_SIZE];

    if (caisson_abi_version() != CAISSON_ABI_VERSION ||
        caisson_v1_blob_id(blob, sizeof blob, id, sizeof id) != CAISSON_OK ||
        caisson_v1_blob_path(id, sizeof id, path, sizeof path) != CAISSON_OK) {
        fputs("Caisson could not compute the vault path.\n", stderr);
        return 1;
    }

    const char expected[] =
        "blobs/6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85.age";
    _Static_assert(sizeof path == sizeof expected, "unexpected path size");
    if (memcmp(path, expected, sizeof path) != 0) {
        fputs("Unexpected vault address.\n", stderr);
        return 1;
    }
    puts(path);
    return 0;
}
