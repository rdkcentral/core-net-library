/*
* Copyright 2020 Comcast Cable Communications Management, LLC
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
*     http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*
* SPDX-License-Identifier: Apache-2.0
*/
#ifndef _LIBNET_H
#define _LIBNET_H

#if !defined(_LINUX_IF_H) && !defined(_NET_IF_H)
#include <net/if.h>
#endif
#include <ctype.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#define IP_ARG_SIZE 512

/*
 *        Neighbour Cache Entry States.
 */
#define NEIGH_STATE_INCOMPLETE   0x01
#define NEIGH_STATE_REACHABLE    0x02
#define NEIGH_STATE_STALE        0x04
#define NEIGH_STATE_DELAY        0x08
#define NEIGH_STATE_PROBE        0x10
#define NEIGH_STATE_FAILED       0x20
#define NEIGH_STATE_NOARP        0x40
#define NEIGH_STATE_PERMANENT    0x80
#define NEIGH_STATE_NONE         0x00
#endif

/*H001*/
static inline int cnl_config_token_valid_n(const char *token, size_t limit,
                                          int limited, int interface_field)
{
        const unsigned char *p = (const unsigned char *)token;
        size_t i = 0;

        if (p == NULL)
                return 0;
        if (limited && limit == 0)
                return 1;

        while (!limited || i < limit) {
                unsigned char c = p[i];
                if (c == '\0')
                        return i != 0 &&
                               !(interface_field &&
                                 ((i == 1 && p[0] == '.') ||
                                  (i == 2 && p[0] == '.' && p[1] == '.')));
                if (interface_field) {
                        if (isspace(c) || iscntrl(c) || c == '/')
                                return 0;
                } else if (!isdigit(c) && !isalpha(c) &&
                           strchr("_.:/-+@", c) == NULL) {
                        return 0;
                }
                i++;
        }
        return i != 0;
}

static inline int cnl_config_token_valid(const char *token)
{
        return cnl_config_token_valid_n(token, 0, 0, 0);
}

static inline int cnl_config_format(char *output, size_t output_size,
                                    const char *format, ...)
{
        va_list args;
        const char *p;
        char spec[64];
        size_t used = 0;
        int written;

        if (output == NULL || output_size == 0 || format == NULL)
                return -1;

#define CNL_FORMAT_VALUE(value) do {                                    \
        if (width_star && precision_star)                              \
                written = snprintf(output + used, output_size - used,  \
                                   spec, width_value, precision_value,  \
                                   (value));                           \
        else if (width_star)                                           \
                written = snprintf(output + used, output_size - used,  \
                                   spec, width_value, (value));        \
        else if (precision_star)                                       \
                written = snprintf(output + used, output_size - used,  \
                                   spec, precision_value, (value));     \
        else                                                           \
                written = snprintf(output + used, output_size - used,  \
                                   spec, (value));                     \
        if (written < 0 || (size_t)written >= output_size - used)      \
                goto invalid;                                          \
        used += (size_t)written;                                       \
} while (0)

        va_start(args, format);
        for (p = format; *p != '\0'; p++) {
                if (*p != '%') {
                        if (used + 1 >= output_size)
                                goto invalid;
                        output[used++] = *p;
                        continue;
                }

                const char *spec_start = p;
                enum {
                        CNL_LENGTH_DEFAULT,
                        CNL_LENGTH_H,
                        CNL_LENGTH_HH,
                        CNL_LENGTH_L,
                        CNL_LENGTH_LL,
                        CNL_LENGTH_Z,
                        CNL_LENGTH_J,
                        CNL_LENGTH_T
                } length = CNL_LENGTH_DEFAULT;

                int precision = -1;
                int width_star = 0;
                int width_value = 0;
                int precision_star = 0;
                int precision_value = 0;
                p++;
                if (*p == '%') {
                        if (used + 1 >= output_size)
                                goto invalid;
                        output[used++] = '%';
                        continue;
                }

                while (strchr("-+ #0", *p) != NULL && *p != '\0')
                        p++;
                if (*p == '*') {
                        width_star = 1;
                        width_value = va_arg(args, int);
                        p++;
                }
                while (*p >= '0' && *p <= '9')
                        p++;
                if (*p == '.') {
                        p++;
                        precision = 0;
                        if (*p == '*') {
                                precision_star = 1;
                                precision_value = va_arg(args, int);
                                precision = precision_value;
                                p++;
                        }
                        while (!precision_star &&
                               *p >= '0' && *p <= '9') {
                                precision = precision * 10 + (*p - '0');
                                p++;
                        }
                }

                if (*p == 'h') {
                        length = CNL_LENGTH_H;
                        if (p[1] == 'h') {
                                length = CNL_LENGTH_HH;
                                p++;
                        }
                        p++;
                } else if (*p == 'l') {
                        length = CNL_LENGTH_L;
                        if (p[1] == 'l') {
                                length = CNL_LENGTH_LL;
                                p++;
                        }
                        p++;
                } else if (*p == 'z' || *p == 'j' || *p == 't') {
                        length = *p == 'z' ? CNL_LENGTH_Z :
                                 *p == 'j' ? CNL_LENGTH_J : CNL_LENGTH_T;
                        p++;
                } else if (*p == 'L') {
                        goto invalid;
                }

                if (*p == '\0' || (size_t)(p - spec_start + 1) >= sizeof(spec))
                        goto invalid;
                memcpy(spec, spec_start, (size_t)(p - spec_start + 1));
                spec[p - spec_start + 1] = '\0';

                if (*p == 's') {
                        const char *value = va_arg(args, const char *);
                        int interface_field =
                                (used >= 4 &&
                                 memcmp(output + used - 4, "dev ", 4) == 0) ||
                                (used >= 4 &&
                                 memcmp(output + used - 4, "iif ", 4) == 0) ||
                                (used >= 4 &&
                                 memcmp(output + used - 4, "oif ", 4) == 0);
                        if (length != CNL_LENGTH_DEFAULT ||
                            !cnl_config_token_valid_n(
                                    value,
                                    precision >= 0 ? (size_t)precision : 0,
                                    precision >= 0, interface_field))
                                goto invalid;
                        CNL_FORMAT_VALUE(value);
                } else if (*p == 'd' || *p == 'i') {
                        if (length == CNL_LENGTH_L)
                                CNL_FORMAT_VALUE(va_arg(args, long));
                        else if (length == CNL_LENGTH_LL)
                                CNL_FORMAT_VALUE(va_arg(args, long long));
                        else if (length == CNL_LENGTH_Z)
                                CNL_FORMAT_VALUE(va_arg(args, ssize_t));
                        else if (length == CNL_LENGTH_J)
                                CNL_FORMAT_VALUE(va_arg(args, intmax_t));
                        else if (length == CNL_LENGTH_T)
                                CNL_FORMAT_VALUE(va_arg(args, ptrdiff_t));
                        else
                                CNL_FORMAT_VALUE(va_arg(args, int));
                } else if (*p == 'u' || *p == 'o' ||
                           *p == 'x' || *p == 'X') {
                        if (length == CNL_LENGTH_L)
                                CNL_FORMAT_VALUE(
                                        va_arg(args, unsigned long));
                        else if (length == CNL_LENGTH_LL)
                                CNL_FORMAT_VALUE(
                                        va_arg(args, unsigned long long));
                        else if (length == CNL_LENGTH_Z)
                                CNL_FORMAT_VALUE(va_arg(args, size_t));
                        else if (length == CNL_LENGTH_J)
                                CNL_FORMAT_VALUE(va_arg(args, uintmax_t));
                        else if (length == CNL_LENGTH_T)
                                goto invalid;
                        else
                                CNL_FORMAT_VALUE(
                                        va_arg(args, unsigned int));
                } else if (*p == 'c' &&
                           length == CNL_LENGTH_DEFAULT) {
                        int value = va_arg(args, int);
                        char one[2] = { (char)value, '\0' };
                        if (!cnl_config_token_valid(one))
                                goto invalid;
                        CNL_FORMAT_VALUE(value);
                } else {
                        goto invalid;
                }
        }

        output[used] = '\0';
        va_end(args);
        return (int)used;

invalid:
        output[0] = '\0';
        va_end(args);
        return -1;
#undef CNL_FORMAT_VALUE
}

typedef enum {
        CNL_STATUS_SUCCESS = 0,
        CNL_STATUS_FAILURE = -1
} libnet_status;

typedef enum {
        STP_DISABLED = 0,
        STP_LISTENING = 1,
        STP_LEARNING = 2,
        STP_FORWARDING = 3,
        STP_BLOCKING = 4,
} bridge_stp_state;

struct bridge_info {
#define MAX_SLAVE_COUNT 8
        int slave_count; /* Number of availble slave count */
        struct nl_cache *link_cache;
        char *slave_name[MAX_SLAVE_COUNT]; /* slave names are stored in each index */
};

/*
 *        bridge stp states
 */
struct _neighbour_info {
        int state; /* neighbour table reachable state */
        char *local; /* ip address */
        char *mac; /* mac address */
        char *ifname; /* interface name*/
};

struct neighbour_info {
#define INITIAL_NEIGH_CAPACITY 32
        int neigh_count;
        int neigh_capacity; 
        struct _neighbour_info *neigh_arr;
};

typedef enum _cnl_ifstats_mask {
        IFSTAT_RXTX_PACKET  = 0x01,
        IFSTAT_RXTX_BYTES   = 0x02,
        IFSTAT_RXTX_ERRORS  = 0x04,
        IFSTAT_RXTX_DROPPED = 0x08,
        IFSTAT_RXTX_ALL     = 0x0F
} cnl_ifstats_mask;

typedef struct _cnl_iface_stats {
        uint64_t rx_packet; /* Packets received */
        uint64_t tx_packet; /* Packets sent */
        uint64_t rx_bytes; /* Bytes received */
        uint64_t tx_bytes; /* Bytes sent */
        uint64_t rx_errors; /* Receive errors */
        uint64_t tx_errors; /* Send errors */
        uint64_t rx_dropped; /* Received packets dropped */
        uint64_t tx_dropped; /* Packets dropped during transmit */
        // Add as required
} cnl_iface_stats;

struct callback_data {
    char *ipv6_addr;
    int found;
};

/**
 * set_log_fd
 * @flog: file descriptor
 *
 * Set file descriptor for log messages
 */
libnet_status set_log_fd(FILE *flog);

/**
 * file_write
 * @file_name: File name to write
 * @buf: write buffer
 * @count: No of bytes to be written
 *
 * Write buffer to a file
 */
libnet_status file_write(const char *file_name ,const char *buf, size_t count);

#define write_kernel_param(KERNEL_PARAM, VAL) file_write(KERNEL_PARAM , VAL, strlen(VAL)+1)

/**
 * file_read
 * @file_name: File name to read
 * @buf: read buffer
 * @count: No of bytes to be read
 *
 * Read from file to buffer
 */
libnet_status file_read(const char *file_name, char *buf, size_t count);

/**
 * vlan_create
 * @if_name: Name of the interface
 * @vid: vlan id
 *
 * Add vlan interface
 */
libnet_status vlan_create(const char *if_name, int vid);

/**
 * vlan_delete
 * @vlan_name: Name of the vlan interface
 *
 * Remove vlan interface
 */
libnet_status vlan_delete(const char* vlan_name);

/**
 * bridge_create
 * @bridge_name: Name of the bridge interface
 *
 * Add bridge interface
 */
libnet_status bridge_create(const char* bridge_name);

/**
 * bridge_delete
 * @bridge_name: Name of the bridge interface
 *
 * Remove bridge interface
 */
libnet_status bridge_delete(const char* bridge_name);

/**
 * bridge_set_stp
 * @bridge_name: Name of the bridge
 * @val: To enable STP or not ("off" if disabled, "on" if enabled)
 *
 * Enable/Disable spanning tree protocol for bridge interface
 */
libnet_status bridge_set_stp(const char *bridge_name, char *val);

/**
 * interface_add_to_bridge
 * @bridge_name: Name of the bridge
 * @if_name: slave interface name
 *
 * Add interface to bridge
 */
libnet_status interface_add_to_bridge(const char* bridge_name, const char* if_name);

/**
 * interface_remove_from_bridge
 * @if_name: slave interface name
 *
 * Remove interface from bridge
 */
libnet_status interface_remove_from_bridge (const char *if_name);

/**
 * bridge_get_info
 * @bridge_name: bridge interface name
 * @bridge: bridge structure to fill
 * Get bridge details
 */
libnet_status bridge_get_info(char *bridge_name, struct bridge_info *bridge);

/**
 * bridge_free_info
 * @bridge: bridge_info memory to free
 * Free bridge_info members
 */
void bridge_free_info(struct bridge_info *bridge);

/**
 * interface_up
 * @if_name: interface name
 *
 * Set interface state as UP
 */
libnet_status interface_up(char *if_name);

/**
 * interface_down
 * @if_name: interface name
 *
 * Set interface state as DOWN
 */
libnet_status interface_down(char *if_name);

/**
 * interface_set_mtu
 * @if_name: interface name
 * @val: new mtu value
 *
 * Set mtu for an interface
 */
libnet_status interface_set_mtu(const char *if_name, char *val);

/**
 * interface_set_flags
 * @if_name: interface name
 * @flags: netdevice flags
 *
 * Set interface flags
 */
libnet_status interface_set_flags(char *if_name, unsigned int flags);

/**
 * interface_set_allmulticast
 * @if_name: interface name
 *
 * Set allmulticast for an interface
 */
#define interface_set_allmulticast(if_name) interface_set_flags(if_name, IFF_ALLMULTI)

/**
 * interface_get_mac
 * @if_name: interface name
 * @mac: read buffer for mac
 * @size: mac buffer size
 *
 * Get mac address of an interface
 */
libnet_status interface_get_mac(const char *if_name, char *mac, size_t size);

/**
 * interface_set_mac
 * @if_name: interface name
 * @mac: write buffer for mac
 *
 * Set mac address of an interface
 */
libnet_status interface_set_mac(const char *if_name, char *mac);

/**
 * interface_get_ip
 * @if_name: interface name
 *
 * Get the ip address of an interface
 */
libnet_status interface_exist(const char *iface_name);

/**
 * interface_set_netmask
 * @if_name: interface name
 * @netmask: netmask
 * Set the netmask address of an interface
 */
libnet_status interface_set_netmask(const char* if_name, const char *netmask);

/**
 * interface_get_ip
 * @if_name: interface name
 *
 * Get the ip address of an interface
 */
char* interface_get_ip(const char* if_name);

/**
 * interface_rename
 * @if_name: interface name
 * @new_name: new interface name
 *
 * Rename interface
 * This operation is not recommended if the device is running or
 * has some addresses already configured.
 */
libnet_status interface_rename(char *if_name, char *new_name);

/**
 * interface_delete
 * @name: interface name
 *
 * Delete an interface
 */
libnet_status interface_delete(char *name);

/**
 * interface_get_stats
 * @ifStatsMask: Get the interface needed information by bitmask
 * @if_name: Name of the interface for information
 * @stats: Structure for interface stats
 *
 * Added for getting interface statistics
 */
libnet_status interface_get_stats(cnl_ifstats_mask ifstats_mask, const char* if_name,
                                  cnl_iface_stats *stats);

/**
 * addr_add
 * @args: ip address, [netmask, broadcast & family]
 *
 * Configure interface ip configurations
 */
libnet_status addr_add(char *args);

#define addr_add_va_arg(FMT, ...) ({                                   \
                        int _ret = CNL_STATUS_FAILURE;                  \
                        char _buf[IP_ARG_SIZE];                        \
                        if (cnl_config_format(_buf, sizeof(_buf), FMT, __VA_ARGS__) >= 0) \
                                _ret = addr_add(_buf);                  \
                        _ret;                                          \
                })

#define interface_set_ip(if_name, address)              \
                addr_add_va_arg("dev %s %s", if_name, address)

/**
 * addr_delete
 * @args: ip address, [netmask, broadcast & family]
 *
 * Delete ip address of an interface
 */
libnet_status addr_delete(char *args);

#define addr_delete_va_arg(FMT, ...) ({                                \
                        int _ret = CNL_STATUS_FAILURE;                  \
                        char _buf[IP_ARG_SIZE];                        \
                        if (cnl_config_format(_buf, sizeof(_buf), FMT, __VA_ARGS__) >= 0) \
                                _ret = addr_delete(_buf);               \
                        _ret;                                          \
                })

/**
 * addr_derive_broadcast
 * @ip: IP address of the interface
 * @prefix_len: address bits (excluding broadcast bits)
 * @bcast: broadcast address
 * @size: broadcast buffer size
 *
 * Derive broadcast address using ip & prefix values
 */
libnet_status addr_derive_broadcast(char *ip, unsigned int prefix_len, char *bcast, int size);

/**
 * route_add
 * @args: routing configuration [default, device, table, via]
 *
 * Add routing table entry
 */
libnet_status route_add(char *args);

#define route_add_va_arg(FMT, ...) ({                                  \
                        int _ret = CNL_STATUS_FAILURE;                  \
                        char _buf[IP_ARG_SIZE];                        \
                        if (cnl_config_format(_buf, sizeof(_buf), FMT, __VA_ARGS__) >= 0) \
                                _ret = route_add(_buf);                 \
                        _ret;                                          \
                })

/**
 * route_delete
 * @args: routing configuration [default, device, table, via]
 *
 * Delete routing table entry
 */
libnet_status route_delete(char *args);

#define route_delete_va_arg(FMT, ...) ({                               \
                        int _ret = CNL_STATUS_FAILURE;                  \
                        char _buf[IP_ARG_SIZE];                        \
                        if (cnl_config_format(_buf, sizeof(_buf), FMT, __VA_ARGS__) >= 0) \
                                _ret = route_delete(_buf);              \
                        _ret;                                          \
                })

/**
 * rule_add
 * @args: policy routing configuration [input interface, output interface, table]
 *
 * Add policy routing table entry
 */
libnet_status rule_add(char *arg);

#define rule_add_va_arg(FMT, ...) ({                                   \
                        int _ret = CNL_STATUS_FAILURE;                  \
                        char _buf[IP_ARG_SIZE];                        \
                        if (cnl_config_format(_buf, sizeof(_buf), FMT, __VA_ARGS__) >= 0) \
                                _ret = rule_add(_buf);                  \
                        _ret;                                          \
                })

/**
 * rule_delete
 * @args: policy routing configuration [input interface, output interface, table]
 *
 * Remove policy routing table entry
 */
libnet_status rule_delete(char *arg);

#define rule_delete_va_arg(FMT, ...) ({                                \
                        int _ret = CNL_STATUS_FAILURE;                  \
                        char _buf[IP_ARG_SIZE];                        \
                        if (cnl_config_format(_buf, sizeof(_buf), FMT, __VA_ARGS__) >= 0) \
                                _ret = rule_delete(_buf);               \
                        _ret;                                          \
                })

/**
 * tunnel_add_ip4ip6
 *  @tunnel_name: Tunnel interface name
 *  @dev_name: Device name
 *  @local_ip6: Local ipv6 address
 *  @remote_ip6: Remote ipv6 address
 *  @encaplimit: Encapsulation max size
 * Add ip4ip6 tunnel interface
 */
libnet_status tunnel_add_ip4ip6(const char *tunnel_name, const char *dev_name,
                                const char *local_ip6, const char *remote_ip6,
                                const char *encaplimit);

#define tunnel_delete_ip4ip6(tunnel_name) interface_delete(tunnel_name)

/**
 * neighbour_delete
 * @dev: interface name
 * @ip: ip address
 *
 * Delete an entry in neighbour table
 */
libnet_status neighbour_delete(char *dev, char *ip);

/**
 * neighbour_get_list - lists all entries except for NEIGH_STATE_NONE,
 * NEIGH_STATE_NOARP and NEIGH_STATE_PERMANENT.
 * @arr: array to fill neighbour table
 * Get bridge details
 */
libnet_status neighbour_get_list(struct neighbour_info *arr, char *mac, char *if_name, int af_filter);

/**
 * @brief Free members of neighbour_info structure
 *
 * @param pointer to neighbour table structure 
 * @return void This function does not return a value
 */
void neighbour_free_neigh(struct neighbour_info *neigh_info);

/**
 * interface_status
 * @if_name: interface name
 * @status: pointer to an integer to store the status (1 for UP, 0 for DOWN)
 *
 * Get the current status of the network interface.
 */
libnet_status interface_status(char *if_name, int *status);

/**
 * get_ipv6_address
 * @if_name: interface name
 * @ipv6_addr: buffer to store the IPv6 address
 * @addr_len: size of the buffer
 *
 * Get the IPv6 address of the network interface.
 */
libnet_status get_ipv6_address(char *if_name, char *ipv6_addr, size_t addr_len);

/**
 * neighbour_free_neigh
 * @neigh_info: neighbour table structure
 * Free neighbour_info members
 */
void neighbour_free_neigh(struct neighbour_info *neigh_info);

/**
 * init_neighbour_info
 * 
 * Allocate neighbour_info members dynamically
 */
struct neighbour_info* init_neighbour_info(void);
