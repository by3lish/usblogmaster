// SPDX-License-Identifier: GPL-2.0
/*
 * Linux USB Telemetry & Security Enforcement Kernel Module
 *
 * Captures USB device and bus lifecycle events, inspects active interface
 * descriptors for BadUSB/HID-spoofing anomalies, enforces kernel-level USB
 * authorization policies, and streams binary telemetry frames to userspace
 * via per-client kfifo ring buffers exposed through /dev/usblogger.
 *
 * Copyright (C) 2024-2026 by3lish
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kfifo.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/usb.h>
#include <linux/usb/ch9.h>
#include <linux/version.h>
#include <linux/wait.h>

#include "usblogger_abi.h"

#define USBLOGGER_KFIFO_CAP	256U

struct usblogger_client {
	struct list_head list;
	DECLARE_KFIFO_PTR(fifo, struct usblogger_event);
	spinlock_t fifo_lock;
	wait_queue_head_t waitq;
	struct usblogger_event *rx_buf;
	u64 dropped;
};

static dev_t usblogger_devt;
static struct cdev usblogger_cdev;
static struct class *usblogger_class;
static struct device *usblogger_device;

static DEFINE_SPINLOCK(clients_lock);
static LIST_HEAD(clients_list);
static atomic_t active_client_count = ATOMIC_INIT(0);

static DEFINE_SPINLOCK(policy_lock);
static u32 current_policy_mode = USBLOGGER_MODE_AUDIT;
static struct usblogger_allow_entry allowlist[USBLOGGER_MAX_ALLOWLIST];
static u32 allowlist_count;

static atomic64_t event_seq = ATOMIC64_INIT(0);
static atomic64_t stat_total_events = ATOMIC64_INIT(0);
static atomic64_t stat_dropped_events = ATOMIC64_INIT(0);
static atomic64_t stat_blocked_events = ATOMIC64_INIT(0);
static atomic64_t stat_flagged_events = ATOMIC64_INIT(0);

static bool module_exiting;

static const char *policy_mode_to_str(u32 mode)
{
	switch (mode) {
	case USBLOGGER_MODE_AUDIT:
		return "audit";
	case USBLOGGER_MODE_ALLOWLIST:
		return "allowlist";
	case USBLOGGER_MODE_BLOCK_STORAGE:
		return "block_storage";
	case USBLOGGER_MODE_HID_GUARD:
		return "hid_guard";
	default:
		return "unknown";
	}
}

static int parse_policy_mode(const char *str, u32 *out_mode)
{
	if (sysfs_streq(str, "audit") || sysfs_streq(str, "0")) {
		*out_mode = USBLOGGER_MODE_AUDIT;
		return 0;
	}
	if (sysfs_streq(str, "allowlist") || sysfs_streq(str, "1")) {
		*out_mode = USBLOGGER_MODE_ALLOWLIST;
		return 0;
	}
	if (sysfs_streq(str, "block_storage") || sysfs_streq(str, "2")) {
		*out_mode = USBLOGGER_MODE_BLOCK_STORAGE;
		return 0;
	}
	if (sysfs_streq(str, "hid_guard") || sysfs_streq(str, "3")) {
		*out_mode = USBLOGGER_MODE_HID_GUARD;
		return 0;
	}
	return -EINVAL;
}

static int param_set_mode(const char *val, const struct kernel_param *kp)
{
	u32 parsed;
	unsigned long flags;
	int ret;

	ret = parse_policy_mode(val, &parsed);
	if (ret)
		return ret;

	spin_lock_irqsave(&policy_lock, flags);
	current_policy_mode = parsed;
	spin_unlock_irqrestore(&policy_lock, flags);

	pr_info("policy mode updated via module_param to '%s'\n",
		policy_mode_to_str(parsed));
	return 0;
}

static int param_get_mode(char *buffer, const struct kernel_param *kp)
{
	u32 mode;
	unsigned long flags;

	spin_lock_irqsave(&policy_lock, flags);
	mode = current_policy_mode;
	spin_unlock_irqrestore(&policy_lock, flags);

	return sysfs_emit(buffer, "%s\n", policy_mode_to_str(mode));
}

static const struct kernel_param_ops mode_param_ops = {
	.set = param_set_mode,
	.get = param_get_mode,
};

module_param_cb(mode, &mode_param_ops, NULL, 0644);
MODULE_PARM_DESC(mode,
		 "Enforcement mode: audit, allowlist, block_storage, hid_guard");

/*
 * Strip or neutralize newlines and non-printable ASCII control characters
 * from USB string descriptors to prevent downstream log injection.
 */
static void sanitize_usb_string(char *dst, size_t dst_len, const char *src)
{
	size_t i = 0;
	unsigned char c;

	if (!dst || dst_len == 0)
		return;

	if (!src) {
		dst[0] = '\0';
		return;
	}

	while (src[i] != '\0' && i < dst_len - 1) {
		c = (unsigned char)src[i];
		if (c == '\n' || c == '\r' || c == '\t')
			dst[i] = ' ';
		else if (c < 0x20 || c >= 0x7f)
			dst[i] = '?';
		else
			dst[i] = (char)c;
		i++;
	}
	dst[i] = '\0';
}

static u32 map_usb_speed(enum usb_device_speed speed)
{
	switch (speed) {
	case USB_SPEED_LOW:
		return USBLOGGER_SPEED_LOW;
	case USB_SPEED_FULL:
		return USBLOGGER_SPEED_FULL;
	case USB_SPEED_HIGH:
		return USBLOGGER_SPEED_HIGH;
	case USB_SPEED_WIRELESS:
		return USBLOGGER_SPEED_WIRELESS;
	case USB_SPEED_SUPER:
		return USBLOGGER_SPEED_SUPER;
	case USB_SPEED_SUPER_PLUS:
		return USBLOGGER_SPEED_SUPER_PLUS;
	default:
		return USBLOGGER_SPEED_UNKNOWN;
	}
}

static bool is_device_allowlisted(u16 vid, u16 pid, const char *serial)
{
	u32 i;
	unsigned long flags;
	bool matched = false;

	spin_lock_irqsave(&policy_lock, flags);
	for (i = 0; i < allowlist_count; i++) {
		if (allowlist[i].vendor_id != vid ||
		    allowlist[i].product_id != pid)
			continue;

		if (allowlist[i].serial[0] == '\0') {
			matched = true;
			break;
		}
		if (serial && strncmp(allowlist[i].serial, serial,
				      USBLOGGER_SERIAL_LEN) == 0) {
			matched = true;
			break;
		}
	}
	spin_unlock_irqrestore(&policy_lock, flags);

	return matched;
}

static int allowlist_add_entry(const struct usblogger_allow_entry *entry)
{
	u32 i;
	unsigned long flags;
	struct usblogger_allow_entry clean;

	memset(&clean, 0, sizeof(clean));
	clean.vendor_id = entry->vendor_id;
	clean.product_id = entry->product_id;
	clean.flags = entry->flags;
	sanitize_usb_string(clean.serial, sizeof(clean.serial), entry->serial);

	spin_lock_irqsave(&policy_lock, flags);
	for (i = 0; i < allowlist_count; i++) {
		if (allowlist[i].vendor_id == clean.vendor_id &&
		    allowlist[i].product_id == clean.product_id &&
		    strncmp(allowlist[i].serial, clean.serial,
			    USBLOGGER_SERIAL_LEN) == 0) {
			allowlist[i] = clean;
			spin_unlock_irqrestore(&policy_lock, flags);
			return 0;
		}
	}

	if (allowlist_count >= USBLOGGER_MAX_ALLOWLIST) {
		spin_unlock_irqrestore(&policy_lock, flags);
		return -ENOSPC;
	}

	allowlist[allowlist_count++] = clean;
	spin_unlock_irqrestore(&policy_lock, flags);
	return 0;
}

static int allowlist_del_entry(const struct usblogger_allow_entry *entry)
{
	u32 i;
	unsigned long flags;
	char clean_serial[USBLOGGER_SERIAL_LEN];

	sanitize_usb_string(clean_serial, sizeof(clean_serial), entry->serial);

	spin_lock_irqsave(&policy_lock, flags);
	for (i = 0; i < allowlist_count; i++) {
		if (allowlist[i].vendor_id == entry->vendor_id &&
		    allowlist[i].product_id == entry->product_id &&
		    strncmp(allowlist[i].serial, clean_serial,
			    USBLOGGER_SERIAL_LEN) == 0) {
			if (i < allowlist_count - 1)
				allowlist[i] = allowlist[allowlist_count - 1];
			memset(&allowlist[allowlist_count - 1], 0,
			       sizeof(allowlist[0]));
			allowlist_count--;
			spin_unlock_irqrestore(&policy_lock, flags);
			return 0;
		}
	}
	spin_unlock_irqrestore(&policy_lock, flags);
	return -ENOENT;
}

static void allowlist_clear_all(void)
{
	unsigned long flags;

	spin_lock_irqsave(&policy_lock, flags);
	memset(allowlist, 0, sizeof(allowlist));
	allowlist_count = 0;
	spin_unlock_irqrestore(&policy_lock, flags);
}

static void broadcast_event(const struct usblogger_event *ev)
{
	struct usblogger_client *client;
	unsigned long cflags;
	unsigned int copied;

	atomic64_inc(&stat_total_events);

	spin_lock_irqsave(&clients_lock, cflags);
	list_for_each_entry(client, &clients_list, list) {
		spin_lock(&client->fifo_lock);
		copied = kfifo_in(&client->fifo, ev, 1);
		if (copied == 0) {
			client->dropped++;
			atomic64_inc(&stat_dropped_events);
		}
		spin_unlock(&client->fifo_lock);

		if (copied > 0)
			wake_up_interruptible(&client->waitq);
	}
	spin_unlock_irqrestore(&clients_lock, cflags);
}

static void inspect_interfaces_and_anomalies(struct usb_device *dev,
					     struct usblogger_event *ev,
					     bool *has_storage,
					     bool *has_hid_kbd,
					     bool *badusb_anomaly)
{
	struct usb_host_config *cfg = dev->actconfig;
	struct usb_interface *intf;
	struct usb_host_interface *alt;
	u8 max_ifs;
	u8 i;
	bool has_vendor = false;
	bool has_cdc = false;
	bool has_hid = false;

	*has_storage = false;
	*has_hid_kbd = false;
	*badusb_anomaly = false;

	if (!cfg)
		return;

	if (dev->speed >= USB_SPEED_SUPER)
		ev->max_power_ma = (u16)cfg->desc.bMaxPower * 8U;
	else
		ev->max_power_ma = (u16)cfg->desc.bMaxPower * 2U;

	max_ifs = cfg->desc.bNumInterfaces;
	if (max_ifs > USBLOGGER_MAX_INTERFACES)
		max_ifs = USBLOGGER_MAX_INTERFACES;

	ev->num_interfaces = max_ifs;

	for (i = 0; i < max_ifs; i++) {
		intf = cfg->interface[i];
		if (!intf)
			continue;

		alt = intf->cur_altsetting ? intf->cur_altsetting :
					     intf->altsetting;
		if (!alt)
			continue;

		ev->interfaces[i].interface_number =
			alt->desc.bInterfaceNumber;
		ev->interfaces[i].interface_class =
			alt->desc.bInterfaceClass;
		ev->interfaces[i].interface_subclass =
			alt->desc.bInterfaceSubClass;
		ev->interfaces[i].interface_protocol =
			alt->desc.bInterfaceProtocol;

		switch (alt->desc.bInterfaceClass) {
		case USB_CLASS_MASS_STORAGE:
			*has_storage = true;
			ev->flags |= USBLOGGER_FLAG_STORAGE_DETECTED;
			break;
		case USB_CLASS_HID:
			has_hid = true;
			if (alt->desc.bInterfaceProtocol == 1) {
				*has_hid_kbd = true;
				ev->flags |= USBLOGGER_FLAG_HID_KBD_DETECTED;
			}
			break;
		case USB_CLASS_COMM:
		case USB_CLASS_CDC_DATA:
			has_cdc = true;
			break;
		case USB_CLASS_VENDOR_SPEC:
			has_vendor = true;
			break;
		default:
			break;
		}
	}

	if (dev->descriptor.bDeviceClass == USB_CLASS_MASS_STORAGE) {
		*has_storage = true;
		ev->flags |= USBLOGGER_FLAG_STORAGE_DETECTED;
	}

	/*
	 * BadUSB / HID-spoofing heuristics:
	 * 1. Mass storage device simultaneously registering an HID keyboard.
	 * 2. Vendor-specific or CDC networking device exposing an HID keyboard.
	 * 3. Top-level hub or storage class masquerading with HID interfaces.
	 */
	if ((*has_storage && *has_hid_kbd) ||
	    ((has_vendor || has_cdc) && *has_hid_kbd) ||
	    ((dev->descriptor.bDeviceClass == USB_CLASS_MASS_STORAGE ||
	      dev->descriptor.bDeviceClass == USB_CLASS_HUB) && has_hid)) {
		*badusb_anomaly = true;
		ev->flags |= USBLOGGER_FLAG_BADUSB_ANOMALY;
	}
}

static void enforce_device_policy(struct usb_device *dev,
				  struct usblogger_event *ev,
				  bool has_storage,
				  bool has_hid_kbd,
				  bool badusb_anomaly)
{
	u32 mode;
	unsigned long flags;
	bool allowlisted;
	bool should_block = false;

	spin_lock_irqsave(&policy_lock, flags);
	mode = current_policy_mode;
	spin_unlock_irqrestore(&policy_lock, flags);

	allowlisted = is_device_allowlisted(ev->vendor_id, ev->product_id,
					    ev->serial);
	if (allowlisted)
		ev->flags |= USBLOGGER_FLAG_ALLOWLIST_MATCH;

	/* Never deauthorize host controller root hubs */
	if (!dev->parent) {
		ev->policy_action = USBLOGGER_ACTION_ALLOWED;
		return;
	}

	switch (mode) {
	case USBLOGGER_MODE_AUDIT:
		should_block = false;
		break;
	case USBLOGGER_MODE_ALLOWLIST:
		if (!allowlisted)
			should_block = true;
		break;
	case USBLOGGER_MODE_BLOCK_STORAGE:
		if (has_storage && !allowlisted)
			should_block = true;
		break;
	case USBLOGGER_MODE_HID_GUARD:
		if ((has_hid_kbd || badusb_anomaly) && !allowlisted)
			should_block = true;
		break;
	default:
		should_block = false;
		break;
	}

	if (should_block) {
		ev->policy_action = USBLOGGER_ACTION_BLOCKED_POLICY;
		ev->flags |= USBLOGGER_FLAG_DEAUTHORIZED;
		atomic64_inc(&stat_blocked_events);
		if (badusb_anomaly)
			atomic64_inc(&stat_flagged_events);

		pr_warn("BLOCKED USB device %04x:%04x (%s) on bus %d path %s [mode=%s]\n",
			ev->vendor_id, ev->product_id,
			ev->product[0] ? ev->product : "unknown",
			ev->busnum, ev->devpath, policy_mode_to_str(mode));

		usb_deauthorize_device(dev);
	} else if (badusb_anomaly) {
		ev->policy_action = USBLOGGER_ACTION_FLAGGED_BADUSB;
		atomic64_inc(&stat_flagged_events);

		pr_warn("FLAGGED BadUSB anomaly %04x:%04x (%s) on bus %d path %s\n",
			ev->vendor_id, ev->product_id,
			ev->product[0] ? ev->product : "unknown",
			ev->busnum, ev->devpath);
	} else {
		ev->policy_action = USBLOGGER_ACTION_ALLOWED;
	}
}

static void populate_common_timestamps(struct usblogger_event *ev, u32 type)
{
	struct timespec64 real_ts;
	struct timespec64 boot_ts;

	memset(ev, 0, sizeof(*ev));
	ev->abi_version = USBLOGGER_ABI_VERSION;
	ev->struct_size = sizeof(*ev);
	ev->seq = (u64)atomic64_inc_return(&event_seq);
	ev->event_type = type;

	ktime_get_real_ts64(&real_ts);
	ktime_get_boottime_ts64(&boot_ts);

	ev->real_tv_sec = real_ts.tv_sec;
	ev->real_tv_nsec = real_ts.tv_nsec;
	ev->boot_tv_sec = boot_ts.tv_sec;
	ev->boot_tv_nsec = boot_ts.tv_nsec;
}

static void handle_usb_device_event(struct usb_device *dev, u32 event_type)
{
	struct usblogger_event *ev;
	bool has_storage = false;
	bool has_hid_kbd = false;
	bool badusb_anomaly = false;

	if (!dev)
		return;

	ev = kzalloc(sizeof(*ev), GFP_KERNEL);
	if (!ev) {
		atomic64_inc(&stat_dropped_events);
		return;
	}

	populate_common_timestamps(ev, event_type);

	ev->vendor_id = le16_to_cpu(dev->descriptor.idVendor);
	ev->product_id = le16_to_cpu(dev->descriptor.idProduct);
	ev->bcd_device = le16_to_cpu(dev->descriptor.bcdDevice);
	ev->device_class = dev->descriptor.bDeviceClass;
	ev->device_subclass = dev->descriptor.bDeviceSubClass;
	ev->device_protocol = dev->descriptor.bDeviceProtocol;
	ev->speed = map_usb_speed(dev->speed);
	ev->busnum = dev->bus ? dev->bus->busnum : 0;
	ev->devnum = dev->devnum;

	if (dev->devpath[0] != '\0')
		sanitize_usb_string(ev->devpath, sizeof(ev->devpath),
				    dev->devpath);
	else
		strscpy(ev->devpath, "0", sizeof(ev->devpath));

	sanitize_usb_string(ev->manufacturer, sizeof(ev->manufacturer),
			    dev->manufacturer);
	sanitize_usb_string(ev->product, sizeof(ev->product), dev->product);
	sanitize_usb_string(ev->serial, sizeof(ev->serial), dev->serial);

	inspect_interfaces_and_anomalies(dev, ev, &has_storage, &has_hid_kbd,
					 &badusb_anomaly);

	if (event_type == USBLOGGER_EVENT_DEVICE_ADD)
		enforce_device_policy(dev, ev, has_storage, has_hid_kbd,
				      badusb_anomaly);
	else
		ev->policy_action = USBLOGGER_ACTION_ALLOWED;

	broadcast_event(ev);
	kfree(ev);
}

static void handle_usb_bus_event(struct usb_bus *bus, u32 event_type)
{
	struct usblogger_event *ev;

	if (!bus)
		return;

	ev = kzalloc(sizeof(*ev), GFP_KERNEL);
	if (!ev) {
		atomic64_inc(&stat_dropped_events);
		return;
	}

	populate_common_timestamps(ev, event_type);
	ev->busnum = bus->busnum;
	ev->device_class = USB_CLASS_HUB;
	ev->policy_action = USBLOGGER_ACTION_ALLOWED;
	strscpy(ev->devpath, "root", sizeof(ev->devpath));
	sanitize_usb_string(ev->product, sizeof(ev->product),
			    bus->bus_name ? bus->bus_name : "USB Host Bus");

	broadcast_event(ev);
	kfree(ev);
}

static int usb_notify_callback(struct notifier_block *nb,
			       unsigned long action, void *data)
{
	switch (action) {
	case USB_DEVICE_ADD:
		handle_usb_device_event(data, USBLOGGER_EVENT_DEVICE_ADD);
		break;
	case USB_DEVICE_REMOVE:
		handle_usb_device_event(data, USBLOGGER_EVENT_DEVICE_REMOVE);
		break;
	case USB_BUS_ADD:
		handle_usb_bus_event(data, USBLOGGER_EVENT_BUS_ADD);
		break;
	case USB_BUS_REMOVE:
		handle_usb_bus_event(data, USBLOGGER_EVENT_BUS_REMOVE);
		break;
	default:
		break;
	}
	return NOTIFY_OK;
}

static struct notifier_block usb_nb = {
	.notifier_call = usb_notify_callback,
};

static int usblogger_open(struct inode *inode, struct file *file)
{
	struct usblogger_client *client;
	unsigned long flags;
	int ret;

	client = kzalloc(sizeof(*client), GFP_KERNEL);
	if (!client)
		return -ENOMEM;

	client->rx_buf = kmalloc(sizeof(*client->rx_buf), GFP_KERNEL);
	if (!client->rx_buf) {
		kfree(client);
		return -ENOMEM;
	}

	ret = kfifo_alloc(&client->fifo, USBLOGGER_KFIFO_CAP, GFP_KERNEL);
	if (ret) {
		kfree(client->rx_buf);
		kfree(client);
		return ret;
	}

	spin_lock_init(&client->fifo_lock);
	init_waitqueue_head(&client->waitq);

	spin_lock_irqsave(&clients_lock, flags);
	list_add_tail(&client->list, &clients_list);
	atomic_inc(&active_client_count);
	spin_unlock_irqrestore(&clients_lock, flags);

	file->private_data = client;
	return 0;
}

static int usblogger_release(struct inode *inode, struct file *file)
{
	struct usblogger_client *client = file->private_data;
	unsigned long flags;

	if (!client)
		return 0;

	spin_lock_irqsave(&clients_lock, flags);
	list_del(&client->list);
	atomic_dec(&active_client_count);
	spin_unlock_irqrestore(&clients_lock, flags);

	kfifo_free(&client->fifo);
	kfree(client->rx_buf);
	kfree(client);
	return 0;
}

static ssize_t usblogger_read(struct file *file, char __user *buf,
			      size_t count, loff_t *ppos)
{
	struct usblogger_client *client = file->private_data;
	size_t copied = 0;
	unsigned int got;
	unsigned long flags;
	int ret;

	if (count < sizeof(struct usblogger_event))
		return -EINVAL;

	while (kfifo_is_empty(&client->fifo)) {
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;

		ret = wait_event_interruptible(client->waitq,
			!kfifo_is_empty(&client->fifo) ||
			READ_ONCE(module_exiting));
		if (ret)
			return ret;

		if (READ_ONCE(module_exiting))
			return 0;
	}

	while (copied + sizeof(struct usblogger_event) <= count) {
		spin_lock_irqsave(&client->fifo_lock, flags);
		got = kfifo_out(&client->fifo, client->rx_buf, 1);
		spin_unlock_irqrestore(&client->fifo_lock, flags);

		if (got == 0)
			break;

		if (copy_to_user(buf + copied, client->rx_buf,
				 sizeof(struct usblogger_event)))
			return copied ? (ssize_t)copied : -EFAULT;

		copied += sizeof(struct usblogger_event);
	}

	return (ssize_t)copied;
}

static __poll_t usblogger_poll(struct file *file, poll_table *wait)
{
	struct usblogger_client *client = file->private_data;
	__poll_t mask = 0;

	poll_wait(file, &client->waitq, wait);

	if (!kfifo_is_empty(&client->fifo))
		mask |= EPOLLIN | EPOLLRDNORM;

	if (READ_ONCE(module_exiting))
		mask |= EPOLLHUP;

	return mask;
}

static long usblogger_ioctl(struct file *file, unsigned int cmd,
			    unsigned long arg)
{
	struct usblogger_client *client = file->private_data;
	void __user *uarg = (void __user *)arg;
	unsigned long flags;

	switch (cmd) {
	case USBLOGGER_IOC_GET_STATUS: {
		struct usblogger_status st;

		memset(&st, 0, sizeof(st));
		st.abi_version = USBLOGGER_ABI_VERSION;

		spin_lock_irqsave(&policy_lock, flags);
		st.policy_mode = current_policy_mode;
		st.allowlist_count = allowlist_count;
		spin_unlock_irqrestore(&policy_lock, flags);

		spin_lock_irqsave(&client->fifo_lock, flags);
		st.kfifo_capacity = kfifo_size(&client->fifo);
		st.kfifo_used = kfifo_len(&client->fifo);
		spin_unlock_irqrestore(&client->fifo_lock, flags);

		st.active_clients = (u32)atomic_read(&active_client_count);
		st.total_events = (u64)atomic64_read(&stat_total_events);
		st.dropped_events = (u64)atomic64_read(&stat_dropped_events);
		st.blocked_events = (u64)atomic64_read(&stat_blocked_events);
		st.flagged_events = (u64)atomic64_read(&stat_flagged_events);

		if (copy_to_user(uarg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case USBLOGGER_IOC_SET_MODE: {
		u32 new_mode;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;

		if (copy_from_user(&new_mode, uarg, sizeof(new_mode)))
			return -EFAULT;

		if (new_mode >= USBLOGGER_MODE_MAX)
			return -EINVAL;

		spin_lock_irqsave(&policy_lock, flags);
		current_policy_mode = new_mode;
		spin_unlock_irqrestore(&policy_lock, flags);

		pr_info("policy mode set via ioctl to '%s'\n",
			policy_mode_to_str(new_mode));
		return 0;
	}
	case USBLOGGER_IOC_GET_MODE: {
		u32 mode;

		spin_lock_irqsave(&policy_lock, flags);
		mode = current_policy_mode;
		spin_unlock_irqrestore(&policy_lock, flags);

		if (copy_to_user(uarg, &mode, sizeof(mode)))
			return -EFAULT;
		return 0;
	}
	case USBLOGGER_IOC_ADD_ALLOW: {
		struct usblogger_allow_entry entry;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;

		if (copy_from_user(&entry, uarg, sizeof(entry)))
			return -EFAULT;

		return allowlist_add_entry(&entry);
	}
	case USBLOGGER_IOC_DEL_ALLOW: {
		struct usblogger_allow_entry entry;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;

		if (copy_from_user(&entry, uarg, sizeof(entry)))
			return -EFAULT;

		return allowlist_del_entry(&entry);
	}
	case USBLOGGER_IOC_CLEAR_ALLOW:
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;

		allowlist_clear_all();
		return 0;
	case USBLOGGER_IOC_LIST_ALLOW: {
		struct usblogger_allow_list *list_copy;
		int ret = 0;

		list_copy = kzalloc(sizeof(*list_copy), GFP_KERNEL);
		if (!list_copy)
			return -ENOMEM;

		spin_lock_irqsave(&policy_lock, flags);
		list_copy->count = allowlist_count;
		list_copy->capacity = USBLOGGER_MAX_ALLOWLIST;
		memcpy(list_copy->entries, allowlist,
		       allowlist_count * sizeof(allowlist[0]));
		spin_unlock_irqrestore(&policy_lock, flags);

		if (copy_to_user(uarg, list_copy, sizeof(*list_copy)))
			ret = -EFAULT;

		kfree(list_copy);
		return ret;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations usblogger_fops = {
	.owner		= THIS_MODULE,
	.open		= usblogger_open,
	.release	= usblogger_release,
	.read		= usblogger_read,
	.poll		= usblogger_poll,
	.unlocked_ioctl	= usblogger_ioctl,
	.llseek		= noop_llseek,
};

/* Sysfs attributes under /sys/class/usblogger/usblogger0/ */
static ssize_t mode_show(struct device *dev, struct device_attribute *attr,
			 char *buf)
{
	u32 mode;
	unsigned long flags;

	spin_lock_irqsave(&policy_lock, flags);
	mode = current_policy_mode;
	spin_unlock_irqrestore(&policy_lock, flags);

	return sysfs_emit(buf, "%s\n", policy_mode_to_str(mode));
}

static ssize_t mode_store(struct device *dev, struct device_attribute *attr,
			  const char *buf, size_t count)
{
	u32 parsed;
	unsigned long flags;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	ret = parse_policy_mode(buf, &parsed);
	if (ret)
		return ret;

	spin_lock_irqsave(&policy_lock, flags);
	current_policy_mode = parsed;
	spin_unlock_irqrestore(&policy_lock, flags);

	pr_info("policy mode updated via sysfs to '%s'\n",
		policy_mode_to_str(parsed));
	return count;
}
static DEVICE_ATTR_RW(mode);

static ssize_t dropped_events_show(struct device *dev,
				   struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%lld\n",
			  (s64)atomic64_read(&stat_dropped_events));
}
static DEVICE_ATTR_RO(dropped_events);

static ssize_t stats_show(struct device *dev, struct device_attribute *attr,
			  char *buf)
{
	u32 mode;
	u32 allow_cnt;
	unsigned long flags;

	spin_lock_irqsave(&policy_lock, flags);
	mode = current_policy_mode;
	allow_cnt = allowlist_count;
	spin_unlock_irqrestore(&policy_lock, flags);

	return sysfs_emit(buf,
			  "abi_version=%u\n"
			  "policy_mode=%s\n"
			  "kfifo_capacity=%u\n"
			  "active_clients=%d\n"
			  "allowlist_count=%u\n"
			  "total_events=%lld\n"
			  "dropped_events=%lld\n"
			  "blocked_events=%lld\n"
			  "flagged_events=%lld\n",
			  USBLOGGER_ABI_VERSION,
			  policy_mode_to_str(mode),
			  USBLOGGER_KFIFO_CAP,
			  atomic_read(&active_client_count),
			  allow_cnt,
			  (s64)atomic64_read(&stat_total_events),
			  (s64)atomic64_read(&stat_dropped_events),
			  (s64)atomic64_read(&stat_blocked_events),
			  (s64)atomic64_read(&stat_flagged_events));
}
static DEVICE_ATTR_RO(stats);

static ssize_t allowlist_show(struct device *dev, struct device_attribute *attr,
			      char *buf)
{
	struct usblogger_allow_entry *snapshot;
	u32 cnt;
	u32 i;
	ssize_t len = 0;
	unsigned long flags;

	snapshot = kmalloc_array(USBLOGGER_MAX_ALLOWLIST, sizeof(*snapshot),
				 GFP_KERNEL);
	if (!snapshot)
		return -ENOMEM;

	spin_lock_irqsave(&policy_lock, flags);
	cnt = allowlist_count;
	memcpy(snapshot, allowlist, cnt * sizeof(*snapshot));
	spin_unlock_irqrestore(&policy_lock, flags);

	for (i = 0; i < cnt; i++) {
		if (snapshot[i].serial[0] != '\0')
			len += sysfs_emit_at(buf, len, "%04x:%04x:%s\n",
					     snapshot[i].vendor_id,
					     snapshot[i].product_id,
					     snapshot[i].serial);
		else
			len += sysfs_emit_at(buf, len, "%04x:%04x\n",
					     snapshot[i].vendor_id,
					     snapshot[i].product_id);
	}

	kfree(snapshot);
	return len;
}
static DEVICE_ATTR_RO(allowlist);

static struct attribute *usblogger_attrs[] = {
	&dev_attr_mode.attr,
	&dev_attr_dropped_events.attr,
	&dev_attr_stats.attr,
	&dev_attr_allowlist.attr,
	NULL,
};
ATTRIBUTE_GROUPS(usblogger);

static int __init usblogger_init(void)
{
	int ret;

	ret = alloc_chrdev_region(&usblogger_devt, 0, 1, USBLOGGER_DEVICE_NAME);
	if (ret < 0) {
		pr_err("failed to allocate chrdev region: %d\n", ret);
		return ret;
	}

	cdev_init(&usblogger_cdev, &usblogger_fops);
	usblogger_cdev.owner = THIS_MODULE;

	ret = cdev_add(&usblogger_cdev, usblogger_devt, 1);
	if (ret < 0) {
		pr_err("failed to add cdev: %d\n", ret);
		goto err_unregister_chrdev;
	}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	usblogger_class = class_create(USBLOGGER_CLASS_NAME);
#else
	usblogger_class = class_create(THIS_MODULE, USBLOGGER_CLASS_NAME);
#endif
	if (IS_ERR(usblogger_class)) {
		ret = PTR_ERR(usblogger_class);
		pr_err("failed to create device class: %d\n", ret);
		goto err_cdev_del;
	}

	usblogger_device = device_create_with_groups(usblogger_class, NULL,
						     usblogger_devt, NULL,
						     usblogger_groups,
						     "usblogger0");
	if (IS_ERR(usblogger_device)) {
		ret = PTR_ERR(usblogger_device);
		pr_err("failed to create sysfs device: %d\n", ret);
		goto err_class_destroy;
	}

	usb_register_notify(&usb_nb);
	pr_info("loaded (abi=v%u, mode=%s, dev=/dev/%s)\n",
		USBLOGGER_ABI_VERSION, policy_mode_to_str(current_policy_mode),
		USBLOGGER_DEVICE_NAME);
	return 0;

err_class_destroy:
	class_destroy(usblogger_class);
err_cdev_del:
	cdev_del(&usblogger_cdev);
err_unregister_chrdev:
	unregister_chrdev_region(usblogger_devt, 1);
	return ret;
}

static void __exit usblogger_exit(void)
{
	struct usblogger_client *client;
	unsigned long flags;

	WRITE_ONCE(module_exiting, true);
	usb_unregister_notify(&usb_nb);

	spin_lock_irqsave(&clients_lock, flags);
	list_for_each_entry(client, &clients_list, list)
		wake_up_interruptible(&client->waitq);
	spin_unlock_irqrestore(&clients_lock, flags);

	device_destroy(usblogger_class, usblogger_devt);
	class_destroy(usblogger_class);
	cdev_del(&usblogger_cdev);
	unregister_chrdev_region(usblogger_devt, 1);

	pr_info("unloaded (total=%lld, blocked=%lld, flagged=%lld, dropped=%lld)\n",
		(s64)atomic64_read(&stat_total_events),
		(s64)atomic64_read(&stat_blocked_events),
		(s64)atomic64_read(&stat_flagged_events),
		(s64)atomic64_read(&stat_dropped_events));
}

module_init(usblogger_init);
module_exit(usblogger_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("by3lish");
MODULE_DESCRIPTION("Enterprise USB Telemetry and Security Enforcement Module");
MODULE_VERSION("1.0.0");
