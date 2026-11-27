/*
 * Copyright (c) 2022 Huawei Technologies Co.,Ltd.
 *
 * DSS is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * dsscmd_cli_msg.c
 *
 *
 * IDENTIFICATION
 *    src/cmd/dsscmd_cli_msg.c
 *
 * -------------------------------------------------------------------------
 */

#include "dss_file.h"
#include "dsscmd_cli_msg.h"

status_t dsscmd_adv_impl(dss_conn_t *conn, const char *vg_name, const char *volume_name)
{
    return dss_add_or_remove_volume(conn, vg_name, volume_name, DSS_CMD_ADD_VOLUME);
}

status_t dsscmd_rmv_impl(dss_conn_t *conn, const char *vg_name, const char *volume_name)
{
    return dss_add_or_remove_volume(conn, vg_name, volume_name, DSS_CMD_REMOVE_VOLUME);
}

status_t dsscmd_extv_impl(
    dss_conn_t *conn, const char *vg_name, const char *volume_name, bool32 *size_unchanged, uint64 *curr_size)
{
    dss_extend_volume_ack_t ack;
    status_t status = dss_extend_volume_on_server(conn, vg_name, volume_name, &ack);
    if (status == CM_SUCCESS) {
        if (size_unchanged != NULL) {
            *size_unchanged = ack.size_unchanged;
        }
        if (curr_size != NULL) {
            *curr_size = ack.curr_size;
        }
    }
    return status;
}
