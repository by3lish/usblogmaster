// SPDX-License-Identifier: GPL-2.0
/*
 * usbloggerd - Enterprise Linux USB Telemetry & Enforcement Daemon
 *
 * Consumes binary USB events from /dev/usblogger via epoll, enriches VID:PID
 * descriptors using the system usb.ids database, enforces startup/SIGHUP
 * policies via ioctl, emits structured JSONL logs with atomic size-based
 * rotation, logs to syslog/journald, and triggers non-blocking alert hooks.
 *
 * Copyright (C) 2024-2026 by3lish
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "usblogger_abi.h"

#define DEFAULT_DEV_PATH	"/dev/usblogger"
#define DEFAULT_CFG_PATH	"/etc/usblogger/usblogger.conf"
#define DEFAULT_LOG_PATH	"/var/log/usblogger/events.jsonl"
#define DEFAULT_ALERT_SCRIPT	"/etc/usblogger/on_alert.sh"
#define DEFAULT_USB_IDS_1	"/usr/share/hwdata/usb.ids"
#define DEFAULT_USB_IDS_2	"/usr/share/misc/usb.ids"
#define DEFAULT_MAX_SIZE_MB	50ULL
#define DEFAULT_MAX_BACKUPS	5U
#define MAX_EPOLL_EVENTS	8
#define USB_IDS_HASH_BUCKETS	32768U

struct usb_ids_node {
	uint32_t key; /* (vid << 16) | pid; pid == 0xFFFF indicates vendor */
	char *name;
	struct usb_ids_node *next;
};

struct daemon_config {
	char dev_path[PATH_MAX];
	char cfg_path[PATH_MAX];
	char log_path[PATH_MAX];
	char alert_script[PATH_MAX];
	char usb_ids_path[PATH_MAX];
	uint64_t max_size_bytes;
	unsigned int max_backups;
	uint32_t policy_mode;
	bool policy_mode_set;
	struct usblogger_allow_entry allowlist[USBLOGGER_MAX_ALLOWLIST];
	uint32_t allowlist_count;
};

static struct usb_ids_node *usb_ids_table[USB_IDS_HASH_BUCKETS];
static FILE *log_fp;
static uint64_t current_log_bytes;

static uint32_t hash_usb_key(uint32_t key)
{
	key ^= key >> 16;
	key *= 0x7feb352dU;
	key ^= key >> 15;
	key *= 0x846ca68bU;
	key ^= key >> 16;
	return key & (USB_IDS_HASH_BUCKETS - 1U);
}

static void usb_ids_free(void)
{
	for (size_t i = 0; i < USB_IDS_HASH_BUCKETS; i++) {
		struct usb_ids_node *cur = usb_ids_table[i];
		while (cur) {
			struct usb_ids_node *next = cur->next;
			free(cur->name);
			free(cur);
			cur = next;
		}
		usb_ids_table[i] = NULL;
	}
}

static void usb_ids_insert(uint16_t vid, uint16_t pid, const char *name)
{
	uint32_t key = ((uint32_t)vid << 16) | (uint32_t)pid;
	uint32_t idx = hash_usb_key(key);
	struct usb_ids_node *node = malloc(sizeof(*node));

	if (!node)
		return;

	node->name = strdup(name);
	if (!node->name) {
		free(node);
		return;
	}
	node->key = key;
	node->next = usb_ids_table[idx];
	usb_ids_table[idx] = node;
}

static const char *usb_ids_lookup(uint16_t vid, uint16_t pid)
{
	uint32_t key = ((uint32_t)vid << 16) | (uint32_t)pid;
	uint32_t idx = hash_usb_key(key);

	for (struct usb_ids_node *cur = usb_ids_table[idx]; cur; cur = cur->next) {
		if (cur->key == key)
			return cur->name;
	}
	return NULL;
}

static void trim_trailing_whitespace(char *s)
{
	size_t len = strlen(s);
	while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
			   s[len - 1] == ' ' || s[len - 1] == '\t')) {
		s[--len] = '\0';
	}
}

static void usb_ids_load(const char *configured_path)
{
	const char *path = configured_path;
	FILE *fp;
	char line[512];
	uint16_t cur_vid = 0;
	bool have_vid = false;
	size_t entries = 0;

	usb_ids_free();

	if (!path || path[0] == '\0' || access(path, R_OK) != 0) {
		if (access(DEFAULT_USB_IDS_1, R_OK) == 0)
			path = DEFAULT_USB_IDS_1;
		else if (access(DEFAULT_USB_IDS_2, R_OK) == 0)
			path = DEFAULT_USB_IDS_2;
		else {
			syslog(LOG_INFO, "usb.ids database not found; continuing without hardware ID enrichment");
			return;
		}
	}

	fp = fopen(path, "r");
	if (!fp) {
		syslog(LOG_WARNING, "failed to open %s: %s", path, strerror(errno));
		return;
	}

	while (fgets(line, sizeof(line), fp)) {
		if (line[0] == '#' || line[0] == '\n' || line[0] == '\r')
			continue;

		/* Class section starts with 'C ' at end of vendor/product block */
		if (line[0] == 'C' && line[1] == ' ')
			break;

		if (line[0] == '\t') {
			/* Product entry: \tXXXX  Product Name */
			if (have_vid && line[1] != '\t' &&
			    isxdigit((unsigned char)line[1]) &&
			    isxdigit((unsigned char)line[2]) &&
			    isxdigit((unsigned char)line[3]) &&
			    isxdigit((unsigned char)line[4]) &&
			    isspace((unsigned char)line[5])) {
				char hex[5];
				char *name = line + 5;

				memcpy(hex, line + 1, 4);
				hex[4] = '\0';
				while (*name == ' ' || *name == '\t')
					name++;
				trim_trailing_whitespace(name);
				if (*name != '\0') {
					uint16_t pid = (uint16_t)strtoul(hex, NULL, 16);
					usb_ids_insert(cur_vid, pid, name);
					entries++;
				}
			}
		} else if (isxdigit((unsigned char)line[0]) &&
			   isxdigit((unsigned char)line[1]) &&
			   isxdigit((unsigned char)line[2]) &&
			   isxdigit((unsigned char)line[3]) &&
			   isspace((unsigned char)line[4])) {
			char hex[5];
			char *name = line + 4;

			memcpy(hex, line, 4);
			hex[4] = '\0';
			while (*name == ' ' || *name == '\t')
				name++;
			trim_trailing_whitespace(name);
			if (*name != '\0') {
				cur_vid = (uint16_t)strtoul(hex, NULL, 16);
				have_vid = true;
				usb_ids_insert(cur_vid, 0xFFFFU, name);
				entries++;
			}
		}
	}

	fclose(fp);
	syslog(LOG_INFO, "loaded %zu hardware entries from %s", entries, path);
}

static int ensure_parent_dir(const char *filepath)
{
	char tmp[PATH_MAX];
	char *slash;

	if (snprintf(tmp, sizeof(tmp), "%s", filepath) >= (int)sizeof(tmp))
		return -ENAMETOOLONG;

	slash = strrchr(tmp, '/');
	if (!slash || slash == tmp)
		return 0;
	*slash = '\0';

	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(tmp, 0750) != 0 && errno != EEXIST)
				return -errno;
			*p = '/';
		}
	}
	if (mkdir(tmp, 0750) != 0 && errno != EEXIST)
		return -errno;
	return 0;
}

static int open_log_file(const struct daemon_config *cfg)
{
	int fd;
	struct stat st;

	if (log_fp) {
		fclose(log_fp);
		log_fp = NULL;
	}

	if (ensure_parent_dir(cfg->log_path) < 0)
		return -1;

	fd = open(cfg->log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
	if (fd < 0)
		return -1;

	if (fstat(fd, &st) == 0)
		current_log_bytes = (uint64_t)st.st_size;
	else
		current_log_bytes = 0;

	log_fp = fdopen(fd, "a");
	if (!log_fp) {
		close(fd);
		return -1;
	}
	return 0;
}

static void rotate_logs_if_needed(const struct daemon_config *cfg,
				  size_t next_record_len)
{
	char src[PATH_MAX];
	char dst[PATH_MAX];

	if (!log_fp) {
		if (open_log_file(cfg) < 0)
			return;
	}

	if (cfg->max_size_bytes == 0 ||
	    current_log_bytes + next_record_len <= cfg->max_size_bytes)
		return;

	fflush(log_fp);
	fclose(log_fp);
	log_fp = NULL;

	if (cfg->max_backups > 0) {
		snprintf(dst, sizeof(dst), "%s.%u", cfg->log_path,
			 cfg->max_backups);
		unlink(dst);

		for (unsigned int i = cfg->max_backups - 1; i >= 1; i--) {
			snprintf(src, sizeof(src), "%s.%u", cfg->log_path, i);
			snprintf(dst, sizeof(dst), "%s.%u", cfg->log_path, i + 1);
			rename(src, dst);
		}

		snprintf(dst, sizeof(dst), "%s.1", cfg->log_path);
		rename(cfg->log_path, dst);
	} else {
		unlink(cfg->log_path);
	}

	if (open_log_file(cfg) < 0) {
		syslog(LOG_ERR, "failed to reopen rotated log %s: %s",
		       cfg->log_path, strerror(errno));
	} else {
		syslog(LOG_INFO, "rotated log file %s (limit %llu bytes)",
		       cfg->log_path, (unsigned long long)cfg->max_size_bytes);
	}
}

static void json_escape_str(char *dst, size_t dst_size, const char *src)
{
	size_t o = 0;

	if (dst_size == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}

	for (size_t i = 0; src[i] != '\0' && o + 7 < dst_size; i++) {
		unsigned char c = (unsigned char)src[i];
		switch (c) {
		case '"':
			dst[o++] = '\\';
			dst[o++] = '"';
			break;
		case '\\':
			dst[o++] = '\\';
			dst[o++] = '\\';
			break;
		case '\b':
			dst[o++] = '\\';
			dst[o++] = 'b';
			break;
		case '\f':
			dst[o++] = '\\';
			dst[o++] = 'f';
			break;
		case '\n':
			dst[o++] = '\\';
			dst[o++] = 'n';
			break;
		case '\r':
			dst[o++] = '\\';
			dst[o++] = 'r';
			break;
		case '\t':
			dst[o++] = '\\';
			dst[o++] = 't';
			break;
		default:
			if (c < 0x20) {
				o += (size_t)snprintf(dst + o, dst_size - o,
						      "\\u%04x", c);
			} else {
				dst[o++] = (char)c;
			}
			break;
		}
	}
	dst[o] = '\0';
}

static const char *event_type_str(uint32_t t)
{
	switch (t) {
	case USBLOGGER_EVENT_DEVICE_ADD:
		return "USB_DEVICE_ADD";
	case USBLOGGER_EVENT_DEVICE_REMOVE:
		return "USB_DEVICE_REMOVE";
	case USBLOGGER_EVENT_BUS_ADD:
		return "USB_BUS_ADD";
	case USBLOGGER_EVENT_BUS_REMOVE:
		return "USB_BUS_REMOVE";
	default:
		return "USB_UNKNOWN";
	}
}

static const char *policy_action_str(uint32_t a)
{
	switch (a) {
	case USBLOGGER_ACTION_ALLOWED:
		return "ALLOWED";
	case USBLOGGER_ACTION_BLOCKED_POLICY:
		return "BLOCKED_POLICY";
	case USBLOGGER_ACTION_FLAGGED_BADUSB:
		return "FLAGGED_BADUSB";
	default:
		return "UNKNOWN";
	}
}

static const char *speed_str(uint32_t s)
{
	switch (s) {
	case USBLOGGER_SPEED_LOW:
		return "Low (1.5 Mbps)";
	case USBLOGGER_SPEED_FULL:
		return "Full (12 Mbps)";
	case USBLOGGER_SPEED_HIGH:
		return "High (480 Mbps)";
	case USBLOGGER_SPEED_WIRELESS:
		return "Wireless (480 Mbps)";
	case USBLOGGER_SPEED_SUPER:
		return "SuperSpeed (5 Gbps)";
	case USBLOGGER_SPEED_SUPER_PLUS:
		return "SuperSpeed+ (10+ Gbps)";
	default:
		return "Unknown";
	}
}

static const char *usb_class_str(uint8_t cls)
{
	switch (cls) {
	case 0x00:
		return "PerInterface";
	case 0x01:
		return "Audio";
	case 0x02:
		return "CDC-Control";
	case 0x03:
		return "HID";
	case 0x05:
		return "Physical";
	case 0x06:
		return "Image";
	case 0x07:
		return "Printer";
	case 0x08:
		return "MassStorage";
	case 0x09:
		return "Hub";
	case 0x0a:
		return "CDC-Data";
	case 0x0b:
		return "SmartCard";
	case 0x0d:
		return "ContentSecurity";
	case 0x0e:
		return "Video";
	case 0x0f:
		return "PersonalHealthcare";
	case 0x10:
		return "AudioVideo";
	case 0xdc:
		return "Diagnostic";
	case 0xe0:
		return "WirelessController";
	case 0xef:
		return "Miscellaneous";
	case 0xfe:
		return "ApplicationSpecific";
	case 0xff:
		return "VendorSpecific";
	default:
		return "Other";
	}
}

static void trigger_alert_hook(const struct daemon_config *cfg,
			       const struct usblogger_event *ev,
			       const char *resolved_vendor,
			       const char *resolved_product)
{
	pid_t pid;

	if (cfg->alert_script[0] == '\0' || access(cfg->alert_script, X_OK) != 0)
		return;

	pid = fork();
	if (pid < 0) {
		syslog(LOG_ERR, "fork() failed for alert hook: %s",
		       strerror(errno));
		return;
	}
	if (pid == 0) {
		char env_seq[64];
		char env_event[64];
		char env_action[64];
		char env_vid[32];
		char env_pid[32];
		char env_vendor[256];
		char env_product[256];
		char env_serial[128];
		char env_devpath[64];
		char env_flags[64];
		char *argv[2];
		char *envp[12];

		snprintf(env_seq, sizeof(env_seq), "USBLOGGER_SEQ=%llu",
			 (unsigned long long)ev->seq);
		snprintf(env_event, sizeof(env_event), "USBLOGGER_EVENT=%s",
			 event_type_str(ev->event_type));
		snprintf(env_action, sizeof(env_action), "USBLOGGER_ACTION=%s",
			 policy_action_str(ev->policy_action));
		snprintf(env_vid, sizeof(env_vid), "USBLOGGER_VID=%04x",
			 ev->vendor_id);
		snprintf(env_pid, sizeof(env_pid), "USBLOGGER_PID=%04x",
			 ev->product_id);
		snprintf(env_vendor, sizeof(env_vendor), "USBLOGGER_VENDOR=%s",
			 resolved_vendor);
		snprintf(env_product, sizeof(env_product), "USBLOGGER_PRODUCT=%s",
			 resolved_product);
		snprintf(env_serial, sizeof(env_serial), "USBLOGGER_SERIAL=%s",
			 ev->serial);
		snprintf(env_devpath, sizeof(env_devpath), "USBLOGGER_DEVPATH=%s",
			 ev->devpath);
		snprintf(env_flags, sizeof(env_flags), "USBLOGGER_FLAGS=0x%x",
			 ev->flags);

		argv[0] = (char *)cfg->alert_script;
		argv[1] = NULL;

		envp[0] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
		envp[1] = env_seq;
		envp[2] = env_event;
		envp[3] = env_action;
		envp[4] = env_vid;
		envp[5] = env_pid;
		envp[6] = env_vendor;
		envp[7] = env_product;
		envp[8] = env_serial;
		envp[9] = env_devpath;
		envp[10] = env_flags;
		envp[11] = NULL;

		execve(cfg->alert_script, argv, envp);
		_exit(127);
	}
}

static void process_event(const struct daemon_config *cfg,
			  const struct usblogger_event *ev)
{
	char ts_iso[64];
	struct tm tm_utc;
	time_t sec = (time_t)ev->real_tv_sec;
	const char *db_vendor = usb_ids_lookup(ev->vendor_id, 0xFFFFU);
	const char *db_product = usb_ids_lookup(ev->vendor_id, ev->product_id);
	const char *eff_vendor = ev->manufacturer[0] ? ev->manufacturer :
				 (db_vendor ? db_vendor : "Unknown");
	const char *eff_product = ev->product[0] ? ev->product :
				  (db_product ? db_product : "Unknown");

	char esc_mfg[160];
	char esc_prod[160];
	char esc_ser[160];
	char esc_db_v[256];
	char esc_db_p[256];
	char esc_path[96];
	char intf_json[1536];
	char record[4096];
	size_t intf_off = 0;
	int rec_len;
	int syslog_prio;
	bool is_alert;

	gmtime_r(&sec, &tm_utc);
	snprintf(ts_iso, sizeof(ts_iso),
		 "%04d-%02d-%02dT%02d:%02d:%02d.%09lldZ",
		 tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
		 tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec,
		 (long long)ev->real_tv_nsec);

	json_escape_str(esc_mfg, sizeof(esc_mfg), eff_vendor);
	json_escape_str(esc_prod, sizeof(esc_prod), eff_product);
	json_escape_str(esc_ser, sizeof(esc_ser), ev->serial);
	json_escape_str(esc_db_v, sizeof(esc_db_v), db_vendor ? db_vendor : "");
	json_escape_str(esc_db_p, sizeof(esc_db_p), db_product ? db_product : "");
	json_escape_str(esc_path, sizeof(esc_path), ev->devpath);

	intf_json[0] = '\0';
	uint8_t n_ifs = ev->num_interfaces;
	if (n_ifs > USBLOGGER_MAX_INTERFACES)
		n_ifs = USBLOGGER_MAX_INTERFACES;

	for (uint8_t i = 0; i < n_ifs; i++) {
		const struct usblogger_interface_desc *id = &ev->interfaces[i];
		int w = snprintf(intf_json + intf_off,
				 sizeof(intf_json) - intf_off,
				 "%s{\"num\":%u,\"class\":%u,\"subclass\":%u,\"protocol\":%u,\"name\":\"%s\"}",
				 i > 0 ? "," : "",
				 id->interface_number,
				 id->interface_class,
				 id->interface_subclass,
				 id->interface_protocol,
				 usb_class_str(id->interface_class));
		if (w < 0 || (size_t)w >= sizeof(intf_json) - intf_off)
			break;
		intf_off += (size_t)w;
	}

	uint64_t boot_ns = (uint64_t)ev->boot_tv_sec * 1000000000ULL +
			   (uint64_t)ev->boot_tv_nsec;

	rec_len = snprintf(
		record, sizeof(record),
		"{\"timestamp\":\"%s\",\"boot_ns\":%llu,\"seq\":%llu,"
		"\"event\":\"%s\",\"action\":\"%s\",\"flags\":%u,"
		"\"vid\":\"%04x\",\"pid\":\"%04x\",\"bcd_device\":\"%04x\","
		"\"vendor\":\"%s\",\"product\":\"%s\",\"serial\":\"%s\","
		"\"usb_ids_vendor\":\"%s\",\"usb_ids_product\":\"%s\","
		"\"device_class\":%u,\"device_subclass\":%u,\"device_protocol\":%u,"
		"\"busnum\":%d,\"devnum\":%d,\"devpath\":\"%s\","
		"\"speed\":\"%s\",\"max_power_ma\":%u,"
		"\"num_interfaces\":%u,\"interfaces\":[%s]}\n",
		ts_iso,
		(unsigned long long)boot_ns,
		(unsigned long long)ev->seq,
		event_type_str(ev->event_type),
		policy_action_str(ev->policy_action),
		ev->flags,
		ev->vendor_id,
		ev->product_id,
		ev->bcd_device,
		esc_mfg,
		esc_prod,
		esc_ser,
		esc_db_v,
		esc_db_p,
		ev->device_class,
		ev->device_subclass,
		ev->device_protocol,
		ev->busnum,
		ev->devnum,
		esc_path,
		speed_str(ev->speed),
		ev->max_power_ma,
		n_ifs,
		intf_json);

	if (rec_len > 0 && (size_t)rec_len < sizeof(record)) {
		rotate_logs_if_needed(cfg, (size_t)rec_len);
		if (log_fp) {
			if (fwrite(record, 1, (size_t)rec_len, log_fp) ==
			    (size_t)rec_len) {
				fflush(log_fp);
				current_log_bytes += (uint64_t)rec_len;
			}
		}
	}

	is_alert = (ev->policy_action == USBLOGGER_ACTION_BLOCKED_POLICY) ||
		   (ev->policy_action == USBLOGGER_ACTION_FLAGGED_BADUSB) ||
		   ((ev->flags & USBLOGGER_FLAG_BADUSB_ANOMALY) != 0);

	syslog_prio = is_alert ? LOG_WARNING : LOG_INFO;
	syslog(syslog_prio,
	       "seq=%llu event=%s action=%s vid=%04x pid=%04x vendor=\"%s\" product=\"%s\" serial=\"%s\" bus=%d dev=%d path=%s speed=\"%s\" power=%umA flags=0x%x",
	       (unsigned long long)ev->seq,
	       event_type_str(ev->event_type),
	       policy_action_str(ev->policy_action),
	       ev->vendor_id,
	       ev->product_id,
	       eff_vendor,
	       eff_product,
	       ev->serial,
	       ev->busnum,
	       ev->devnum,
	       ev->devpath,
	       speed_str(ev->speed),
	       ev->max_power_ma,
	       ev->flags);

	if (is_alert)
		trigger_alert_hook(cfg, ev, eff_vendor, eff_product);
}

static bool parse_mode_string(const char *s, uint32_t *out)
{
	if (strcasecmp(s, "audit") == 0) {
		*out = USBLOGGER_MODE_AUDIT;
		return true;
	}
	if (strcasecmp(s, "allowlist") == 0) {
		*out = USBLOGGER_MODE_ALLOWLIST;
		return true;
	}
	if (strcasecmp(s, "block_storage") == 0) {
		*out = USBLOGGER_MODE_BLOCK_STORAGE;
		return true;
	}
	if (strcasecmp(s, "hid_guard") == 0) {
		*out = USBLOGGER_MODE_HID_GUARD;
		return true;
	}
	return false;
}

static bool parse_allow_rule(const char *val, struct usblogger_allow_entry *out)
{
	unsigned int vid = 0;
	unsigned int pid = 0;
	int consumed = 0;

	memset(out, 0, sizeof(*out));
	if (sscanf(val, "%4x:%4x%n", &vid, &pid, &consumed) != 2)
		return false;
	if (vid > 0xFFFFU || pid > 0xFFFFU)
		return false;

	out->vendor_id = (uint16_t)vid;
	out->product_id = (uint16_t)pid;

	const char *rest = val + consumed;
	if (*rest == ':' || isspace((unsigned char)*rest)) {
		rest++;
		while (isspace((unsigned char)*rest))
			rest++;
		snprintf(out->serial, sizeof(out->serial), "%s", rest);
	} else if (*rest != '\0') {
		return false;
	}

	return true;
}

static void load_config(struct daemon_config *cfg)
{
	FILE *fp;
	char line[512];

	snprintf(cfg->log_path, sizeof(cfg->log_path), "%s", DEFAULT_LOG_PATH);
	snprintf(cfg->alert_script, sizeof(cfg->alert_script), "%s",
		 DEFAULT_ALERT_SCRIPT);
	cfg->usb_ids_path[0] = '\0';
	cfg->max_size_bytes = DEFAULT_MAX_SIZE_MB * 1024ULL * 1024ULL;
	cfg->max_backups = DEFAULT_MAX_BACKUPS;
	cfg->policy_mode = USBLOGGER_MODE_AUDIT;
	cfg->policy_mode_set = false;
	cfg->allowlist_count = 0;

	fp = fopen(cfg->cfg_path, "r");
	if (!fp) {
		syslog(LOG_WARNING, "config %s not readable (%s); using defaults",
		       cfg->cfg_path, strerror(errno));
		return;
	}

	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char *eq;
		char *key;
		char *val;

		while (isspace((unsigned char)*p))
			p++;
		if (*p == '\0' || *p == '#' || *p == ';')
			continue;

		trim_trailing_whitespace(p);
		eq = strchr(p, '=');
		if (!eq)
			continue;

		*eq = '\0';
		key = p;
		val = eq + 1;

		trim_trailing_whitespace(key);
		while (isspace((unsigned char)*val))
			val++;

		if (strcmp(key, "mode") == 0) {
			uint32_t m;
			if (parse_mode_string(val, &m)) {
				cfg->policy_mode = m;
				cfg->policy_mode_set = true;
			} else {
				syslog(LOG_WARNING, "invalid mode '%s' in config", val);
			}
		} else if (strcmp(key, "log_path") == 0) {
			snprintf(cfg->log_path, sizeof(cfg->log_path), "%s", val);
		} else if (strcmp(key, "max_size_mb") == 0) {
			unsigned long long mb = strtoull(val, NULL, 10);
			if (mb > 0)
				cfg->max_size_bytes = mb * 1024ULL * 1024ULL;
		} else if (strcmp(key, "max_backups") == 0) {
			cfg->max_backups = (unsigned int)strtoul(val, NULL, 10);
		} else if (strcmp(key, "alert_script") == 0) {
			snprintf(cfg->alert_script, sizeof(cfg->alert_script),
				 "%s", val);
		} else if (strcmp(key, "usb_ids_path") == 0) {
			snprintf(cfg->usb_ids_path, sizeof(cfg->usb_ids_path),
				 "%s", val);
		} else if (strcmp(key, "allow") == 0) {
			if (cfg->allowlist_count < USBLOGGER_MAX_ALLOWLIST) {
				struct usblogger_allow_entry entry;
				if (parse_allow_rule(val, &entry)) {
					cfg->allowlist[cfg->allowlist_count++] =
						entry;
				} else {
					syslog(LOG_WARNING,
					       "invalid allow rule '%s'", val);
				}
			}
		}
	}

	fclose(fp);
}

static void push_policy_to_kernel(int dev_fd, const struct daemon_config *cfg)
{
	if (cfg->policy_mode_set) {
		uint32_t mode = cfg->policy_mode;
		if (ioctl(dev_fd, USBLOGGER_IOC_SET_MODE, &mode) < 0) {
			syslog(LOG_ERR, "USBLOGGER_IOC_SET_MODE failed: %s",
			       strerror(errno));
		}
	}

	if (ioctl(dev_fd, USBLOGGER_IOC_CLEAR_ALLOW) < 0) {
		syslog(LOG_ERR, "USBLOGGER_IOC_CLEAR_ALLOW failed: %s",
		       strerror(errno));
		return;
	}

	for (uint32_t i = 0; i < cfg->allowlist_count; i++) {
		if (ioctl(dev_fd, USBLOGGER_IOC_ADD_ALLOW,
			  &cfg->allowlist[i]) < 0) {
			syslog(LOG_ERR,
			       "USBLOGGER_IOC_ADD_ALLOW (%04x:%04x) failed: %s",
			       cfg->allowlist[i].vendor_id,
			       cfg->allowlist[i].product_id,
			       strerror(errno));
		}
	}

	syslog(LOG_INFO, "synchronized policy to kernel (allowlist_entries=%u)",
	       cfg->allowlist_count);
}

int main(int argc, char **argv)
{
	struct daemon_config cfg;
	struct sigaction sa_chld;
	sigset_t mask;
	int sig_fd = -1;
	int dev_fd = -1;
	int ep_fd = -1;
	int exit_code = EXIT_FAILURE;

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.dev_path, sizeof(cfg.dev_path), "%s", DEFAULT_DEV_PATH);
	snprintf(cfg.cfg_path, sizeof(cfg.cfg_path), "%s", DEFAULT_CFG_PATH);

	for (int i = 1; i < argc; i++) {
		if ((strcmp(argv[i], "-c") == 0 ||
		     strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
			snprintf(cfg.cfg_path, sizeof(cfg.cfg_path), "%s",
				 argv[++i]);
		} else if ((strcmp(argv[i], "-d") == 0 ||
			    strcmp(argv[i], "--device") == 0) && i + 1 < argc) {
			snprintf(cfg.dev_path, sizeof(cfg.dev_path), "%s",
				 argv[++i]);
		} else if (strcmp(argv[i], "-h") == 0 ||
			   strcmp(argv[i], "--help") == 0) {
			printf("Usage: %s [-c /etc/usblogger/usblogger.conf] [-d /dev/usblogger]\n",
			       argv[0]);
			return EXIT_SUCCESS;
		}
	}

	openlog("usbloggerd", LOG_PID | LOG_NDELAY, LOG_DAEMON);

	/* Reap alert hook child processes automatically without zombies */
	memset(&sa_chld, 0, sizeof(sa_chld));
	sa_chld.sa_handler = SIG_IGN;
	sa_chld.sa_flags = SA_NOCLDWAIT;
	sigaction(SIGCHLD, &sa_chld, NULL);

	sigemptyset(&mask);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGHUP);
	if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0) {
		syslog(LOG_ERR, "sigprocmask failed: %s", strerror(errno));
		goto cleanup;
	}

	sig_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
	if (sig_fd < 0) {
		syslog(LOG_ERR, "signalfd failed: %s", strerror(errno));
		goto cleanup;
	}

	load_config(&cfg);
	usb_ids_load(cfg.usb_ids_path);

	if (open_log_file(&cfg) < 0) {
		syslog(LOG_ERR, "failed to open log file %s: %s",
		       cfg.log_path, strerror(errno));
		goto cleanup;
	}

	dev_fd = open(cfg.dev_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (dev_fd < 0) {
		syslog(LOG_ERR, "failed to open %s: %s",
		       cfg.dev_path, strerror(errno));
		goto cleanup;
	}

	push_policy_to_kernel(dev_fd, &cfg);

	ep_fd = epoll_create1(EPOLL_CLOEXEC);
	if (ep_fd < 0) {
		syslog(LOG_ERR, "epoll_create1 failed: %s", strerror(errno));
		goto cleanup;
	}

	struct epoll_event ev_sig = {
		.events = EPOLLIN,
		.data.fd = sig_fd,
	};
	struct epoll_event ev_dev = {
		.events = EPOLLIN,
		.data.fd = dev_fd,
	};

	if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, sig_fd, &ev_sig) < 0 ||
	    epoll_ctl(ep_fd, EPOLL_CTL_ADD, dev_fd, &ev_dev) < 0) {
		syslog(LOG_ERR, "epoll_ctl failed: %s", strerror(errno));
		goto cleanup;
	}

	syslog(LOG_INFO, "usbloggerd started (device=%s, log=%s)",
	       cfg.dev_path, cfg.log_path);

	bool running = true;
	struct epoll_event events[MAX_EPOLL_EVENTS];
	struct usblogger_event batch[32];

	while (running) {
		int nfds = epoll_wait(ep_fd, events, MAX_EPOLL_EVENTS, -1);
		if (nfds < 0) {
			if (errno == EINTR)
				continue;
			syslog(LOG_ERR, "epoll_wait failed: %s",
			       strerror(errno));
			break;
		}

		for (int i = 0; i < nfds; i++) {
			int fd = events[i].data.fd;

			if (fd == sig_fd) {
				struct signalfd_siginfo fdsi;
				ssize_t s = read(sig_fd, &fdsi, sizeof(fdsi));
				if (s == sizeof(fdsi)) {
					if (fdsi.ssi_signo == SIGHUP) {
						syslog(LOG_INFO, "received SIGHUP; reloading configuration");
						load_config(&cfg);
						usb_ids_load(cfg.usb_ids_path);
						open_log_file(&cfg);
						push_policy_to_kernel(dev_fd, &cfg);
					} else {
						syslog(LOG_INFO, "received signal %u; shutting down",
						       fdsi.ssi_signo);
						running = false;
					}
				}
			} else if (fd == dev_fd) {
				if (events[i].events & (EPOLLHUP | EPOLLERR)) {
					syslog(LOG_ERR, "device %s hung up",
					       cfg.dev_path);
					running = false;
					break;
				}

				for (;;) {
					ssize_t n = read(dev_fd, batch,
							 sizeof(batch));
					if (n < 0) {
						if (errno == EAGAIN ||
						    errno == EWOULDBLOCK)
							break;
						if (errno == EINTR)
							continue;
						syslog(LOG_ERR,
						       "read(%s) failed: %s",
						       cfg.dev_path,
						       strerror(errno));
						running = false;
						break;
					}
					if (n == 0) {
						running = false;
						break;
					}

					size_t count = (size_t)n /
						       sizeof(struct usblogger_event);
					for (size_t j = 0; j < count; j++) {
						if (batch[j].abi_version !=
						    USBLOGGER_ABI_VERSION) {
							syslog(LOG_ERR,
							       "ABI version mismatch: got %u expected %u",
							       batch[j].abi_version,
							       USBLOGGER_ABI_VERSION);
							continue;
						}
						process_event(&cfg, &batch[j]);
					}
				}
			}
		}
	}

	exit_code = EXIT_SUCCESS;

cleanup:
	if (ep_fd >= 0)
		close(ep_fd);
	if (dev_fd >= 0)
		close(dev_fd);
	if (sig_fd >= 0)
		close(sig_fd);
	if (log_fp) {
		fflush(log_fp);
		fclose(log_fp);
	}
	usb_ids_free();
	syslog(LOG_INFO, "usbloggerd stopped");
	closelog();
	return exit_code;
}
