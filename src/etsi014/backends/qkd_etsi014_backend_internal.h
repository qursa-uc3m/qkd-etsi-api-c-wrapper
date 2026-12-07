/*
 * Copyright (C) 2024 QURSA Project
 * SPDX-License-Identifier: MIT
 */

#ifndef QKD_ETSI014_BACKEND_INTERNAL_H
#define QKD_ETSI014_BACKEND_INTERNAL_H

#include "etsi014/api.h"

int parse_response_to_qkd_keys(const char *response,
                               qkd_key_container_t *container);

/*
 * Build the JSON request body of GET_KEY_WITH_IDS (ETSI GS QKD 014, clause
 * 6.4): an object with a key_IDs array of objects with a key_ID field.
 * Returns a string to free(), or NULL on error.
 */
char *build_key_ids_post_data(const qkd_key_ids_t *key_ids);

#endif /* QKD_ETSI014_BACKEND_INTERNAL_H */
