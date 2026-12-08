/*
 * Copyright (C) 2024 QURSA Project
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "etsi014/api.h"
#include "qkd_etsi014_backend_internal.h"

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                    #condition);                                               \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

#define VALID_KEY                                                              \
    "{\"key_ID\":\"b6a2b8ea-cfaf-4f0e-a82f-7c1f51ee8523\","                    \
    "\"key\":\"w99BK6fvDHk8aSIniB9vQ6v8Qr9seSsd6WmuRYgXFoE=\"}"

static void check_accepted(const char *response) {
    qkd_key_container_t container = {0};

    CHECK(parse_response_to_qkd_keys(response, &container) == 0);
    CHECK(container.key_count == 1);
    CHECK(container.keys != NULL);
    qkd_key_container_free(&container);
}

static void check_rejected(const char *response) {
    qkd_key_container_t container = {0};

    CHECK(parse_response_to_qkd_keys(response, &container) == -1);
    CHECK(container.key_count == 0);
    CHECK(container.keys == NULL);
}

/*
 * The GET_KEY_WITH_IDS request body has only the fields of ETSI GS QKD 014,
 * clause 6.4, with every backend: the master SAE ID is in the URL, not in the
 * key ID objects.
 */
#define KEY_ID_1 "b6a2b8ea-cfaf-4f0e-a82f-7c1f51ee8523"
#define KEY_ID_2 "9bd5b6d4-5f3e-4c8a-9d2b-1f0e6a7c8b9d"

static void check_key_ids_post_data(void) {
    qkd_key_id_t ids[] = {{.key_ID = KEY_ID_1}, {.key_ID = KEY_ID_2}};
    qkd_key_ids_t key_ids = {.key_IDs = ids, .key_ID_count = 2};

    char *post_data = build_key_ids_post_data(&key_ids);
    CHECK(post_data != NULL);
    CHECK(strcmp(post_data, "{\"key_IDs\":["
                            "{\"key_ID\":\"" KEY_ID_1 "\"},"
                            "{\"key_ID\":\"" KEY_ID_2 "\"}]}") == 0);
    free(post_data);
}

int main(void) {
    check_accepted("{\"keys\":[" VALID_KEY "]}");
    check_accepted("{\"Keys\":[" VALID_KEY "]}");
    check_rejected("{\"keys\":[" VALID_KEY "],\"Keys\":[" VALID_KEY "]}");
    check_rejected("{\"KEYS\":[" VALID_KEY "]}");
    check_rejected("{\"keys\":null,\"Keys\":[" VALID_KEY "]}");
    check_rejected("{\"keys\":[" VALID_KEY "],\"keys\":[" VALID_KEY "]}");
    check_rejected("{\"keys\":[{\"key_ID\":\"b6a2b8ea-cfaf-4f0e-a82f-"
                   "7c1f51ee8523\",\"Key\":\"w99BK6fvDHk8aSIniB9vQ6v8Qr9seSsd6W"
                   "muRYgXFoE=\"}]}");

    check_key_ids_post_data();

    return EXIT_SUCCESS;
}
