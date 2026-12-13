/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Linux USB Telemetry & Security Enforcement Suite - Kernel/Userspace ABI
 *
 * Copyright (C) 2024-2026 by3lish
 */

#ifndef _USBLOGGER_ABI_H
#define _USBLOGGER_ABI_H

#include <linux/types.h>
#include <linux/ioctl.h>

#define USBLOGGER_ABI_VERSION		1U
#define USBLOGGER_DEVICE_NAME		"usblogger"
#define USBLOGGER_CLASS_NAME		"usblogger"

#define USBLOGGER_STR_LEN		64U
#define USBLOGGER_DEVPATH_LEN		32U
#define USBLOGGER_SERIAL_LEN		64U
#define USBLOGGER_MAX_INTERFACES	16U
#define USBLOGGER_MAX_ALLOWLIST		256U

enum usblogger_event_type {
	USBLOGGER_EVENT_DEVICE_ADD	= 1,
	USBLOGGER_EVENT_DEVICE_REMOVE	= 2,
	USBLOGGER_EVENT_BUS_ADD		= 3,
	USBLOGGER_EVENT_BUS_REMOVE	= 4,
};

enum usblogger_policy_mode {
	USBLOGGER_MODE_AUDIT		= 0,
	USBLOGGER_MODE_ALLOWLIST	= 1,
	USBLOGGER_MODE_BLOCK_STORAGE	= 2,
	USBLOGGER_MODE_HID_GUARD	= 3,
	USBLOGGER_MODE_MAX
};

enum usblogger_policy_action {
	USBLOGGER_ACTION_ALLOWED	= 0,
	USBLOGGER_ACTION_BLOCKED_POLICY	= 1,
	USBLOGGER_ACTION_FLAGGED_BADUSB	= 2,
};

#define USBLOGGER_FLAG_BADUSB_ANOMALY	(1U << 0)
#define USBLOGGER_FLAG_STORAGE_DETECTED	(1U << 1)
#define USBLOGGER_FLAG_HID_KBD_DETECTED	(1U << 2)
#define USBLOGGER_FLAG_ALLOWLIST_MATCH	(1U << 3)
#define USBLOGGER_FLAG_DEAUTHORIZED	(1U << 4)

enum usblogger_usb_speed {
	USBLOGGER_SPEED_UNKNOWN		= 0,
	USBLOGGER_SPEED_LOW		= 1,
	USBLOGGER_SPEED_FULL		= 2,
	USBLOGGER_SPEED_HIGH		= 3,
	USBLOGGER_SPEED_WIRELESS	= 4,
	USBLOGGER_SPEED_SUPER		= 5,
	USBLOGGER_SPEED_SUPER_PLUS	= 6,
};

struct usblogger_interface_desc {
	__u8 interface_number;
	__u8 interface_class;
	__u8 interface_subclass;
	__u8 interface_protocol;
};

struct usblogger_event {
	__u32 abi_version;
	__u32 struct_size;
	__u64 seq;
	__s64 real_tv_sec;
	__s64 real_tv_nsec;
	__s64 boot_tv_sec;
	__s64 boot_tv_nsec;
	__u32 event_type;
	__u32 policy_action;
	__u32 flags;
	__u32 speed;
	__u16 vendor_id;
	__u16 product_id;
	__u16 bcd_device;
	__u16 max_power_ma;
	__u8 device_class;
	__u8 device_subclass;
	__u8 device_protocol;
	__u8 num_interfaces;
	__s32 busnum;
	__s32 devnum;
	__u32 reserved;
	char devpath[USBLOGGER_DEVPATH_LEN];
	char manufacturer[USBLOGGER_STR_LEN];
	char product[USBLOGGER_STR_LEN];
	char serial[USBLOGGER_SERIAL_LEN];
	struct usblogger_interface_desc interfaces[USBLOGGER_MAX_INTERFACES];
};

struct usblogger_allow_entry {
	__u16 vendor_id;
	__u16 product_id;
	__u32 flags;
	char serial[USBLOGGER_SERIAL_LEN];
};

struct usblogger_allow_list {
	__u32 count;
	__u32 capacity;
	struct usblogger_allow_entry entries[USBLOGGER_MAX_ALLOWLIST];
};

struct usblogger_status {
	__u32 abi_version;
	__u32 policy_mode;
	__u32 kfifo_capacity;
	__u32 kfifo_used;
	__u32 active_clients;
	__u32 allowlist_count;
	__u64 total_events;
	__u64 dropped_events;
	__u64 blocked_events;
	__u64 flagged_events;
};

#define USBLOGGER_IOC_MAGIC		'U'
#define USBLOGGER_IOC_GET_STATUS	_IOR(USBLOGGER_IOC_MAGIC, 1, struct usblogger_status)
#define USBLOGGER_IOC_SET_MODE		_IOW(USBLOGGER_IOC_MAGIC, 2, __u32)
#define USBLOGGER_IOC_GET_MODE		_IOR(USBLOGGER_IOC_MAGIC, 3, __u32)
#define USBLOGGER_IOC_ADD_ALLOW		_IOW(USBLOGGER_IOC_MAGIC, 4, struct usblogger_allow_entry)
#define USBLOGGER_IOC_DEL_ALLOW		_IOW(USBLOGGER_IOC_MAGIC, 5, struct usblogger_allow_entry)
#define USBLOGGER_IOC_CLEAR_ALLOW	_IO(USBLOGGER_IOC_MAGIC, 6)
#define USBLOGGER_IOC_LIST_ALLOW	_IOWR(USBLOGGER_IOC_MAGIC, 7, struct usblogger_allow_list)

#endif /* _USBLOGGER_ABI_H */
