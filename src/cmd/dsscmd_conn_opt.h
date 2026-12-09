/*
 * Copyright (c) 2026 Huawei Technologies Co.,Ltd.
 * DSS is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */
#ifndef DSS_CMD_CONN_OPT
#define DSS_CMD_CONN_OPT

/* get opt connection */
dss_conn_t* dss_get_connection_opt(const char *input_args);

/* get opt connection status */
bool8 dss_get_connection_opt_status();

/* disconnection opt connection */
void dss_conn_opt_exit();

#endif
