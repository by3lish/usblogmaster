// SPDX-License-Identifier: GPL-2.0
/*
 * usbloggerctl - Operator CLI for Linux USB Telemetry & Enforcement Suite
 *
 * Subcommands:
 *   live    [--json]
 *   history [--limit N] [--vid-pid XXXX:YYYY] [--blocked-only] [--log-file PATH]
 *   policy  <mode|add|remove|list> ...
 *   status
 *
 * Copyright (C) 2024-2026 by3lish
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "usblogger_abi.h"

#define DEFAULT_DEV_PATH	"/dev/usblogger"
#define DEFAULT_LOG_PATH	"/var/log/usblogger/events.jsonl"

#define C_RESET			"\033[0m"
#define C_BOLD			"\033[1m"
#define C_DIM			"\033[2m"
#define C_RED			"\033[31m"
#define C_GREEN			"\033[32m"
#define C_YELLOW		"\033[33m"
#define C_BLUE			"\033[34m"
#define C_CYAN			"\033[36m"

static volatile sig_atomic_t keep_streaming = 1;

static void handle_sigint(int sig)
{
	(void)sig;
	keep_streaming = 0;
}

static const char *mode_name(uint32_t mode)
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

static bool parse_mode_arg(const char *s, uint32_t *out)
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

static const char *event_name(uint32_t t)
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

static const char *action_name(uint32_t a)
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

static const char *speed_name(uint32_t s)
{
	switch (s) {
	case USBLOGGER_SPEED_LOW:
		return "Low";
	case USBLOGGER_SPEED_FULL:
		return "Full";
	case USBLOGGER_SPEED_HIGH:
		return "High";
	case USBLOGGER_SPEED_WIRELESS:
		return "Wireless";
	case USBLOGGER_SPEED_SUPER:
		return "SuperSpeed";
	case USBLOGGER_SPEED_SUPER_PLUS:
		return "SuperSpeed+";
	default:
		return "N/A";
	}
}

static const char *class_short_name(uint8_t cls)
{
	switch (cls) {
	case 0x01:
		return "Audio";
	case 0x02:
		return "CDC";
	case 0x03:
		return "HID";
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
	case 0x0e:
		return "Video";
	case 0xe0:
		return "Wireless";
	case 0xff:
		return "Vendor";
	default:
		return "Other";
	}
}

static bool parse_vid_pid(const char *str, uint16_t *vid, uint16_t *pid)
{
	unsigned int v = 0;
	unsigned int p = 0;
	int n = 0;

	if (!str)
		return false;
	if (sscanf(str, "%4x:%4x%n", &v, &p, &n) != 2)
		return false;
	if (str[n] != '\0' || v > 0xFFFFU || p > 0xFFFFU)
		return false;

	*vid = (uint16_t)v;
	*pid = (uint16_t)p;
	return true;
}

static void format_class_breakdown(const struct usblogger_event *ev,
				   char *out, size_t out_len)
{
	size_t off = 0;
	uint8_t n = ev->num_interfaces;

	if (n > USBLOGGER_MAX_INTERFACES)
		n = USBLOGGER_MAX_INTERFACES;

	if (n == 0) {
		snprintf(out, out_len, "%s", class_short_name(ev->device_class));
		return;
	}

	out[0] = '\0';
	for (uint8_t i = 0; i < n; i++) {
		const struct usblogger_interface_desc *id = &ev->interfaces[i];
		const char *suffix = "";
		if (id->interface_class == 0x03 && id->interface_protocol == 1)
			suffix = "-Kbd";
		else if (id->interface_class == 0x03 && id->interface_protocol == 2)
			suffix = "-Mouse";

		int w = snprintf(out + off, out_len - off, "%s%s%s",
				 i > 0 ? "," : "",
				 class_short_name(id->interface_class),
				 suffix);
		if (w < 0 || (size_t)w >= out_len - off)
			break;
		off += (size_t)w;
	}
}

static void print_live_event_json(const struct usblogger_event *ev)
{
	char ts[64];
	struct tm tm_utc;
	time_t sec = (time_t)ev->real_tv_sec;
	char classes[256];

	gmtime_r(&sec, &tm_utc);
	snprintf(ts, sizeof(ts), "%04d-%02d-%02dT%02d:%02d:%02d.%09lldZ",
		 tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
		 tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec,
		 (long long)ev->real_tv_nsec);
	format_class_breakdown(ev, classes, sizeof(classes));

	printf("{\"timestamp\":\"%s\",\"seq\":%llu,\"event\":\"%s\","
	       "\"action\":\"%s\",\"flags\":%u,\"vid\":\"%04x\",\"pid\":\"%04x\","
	       "\"vendor\":\"%s\",\"product\":\"%s\",\"serial\":\"%s\","
	       "\"busnum\":%d,\"devnum\":%d,\"devpath\":\"%s\","
	       "\"speed\":\"%s\",\"max_power_ma\":%u,\"classes\":\"%s\"}\n",
	       ts, (unsigned long long)ev->seq, event_name(ev->event_type),
	       action_name(ev->policy_action), ev->flags,
	       ev->vendor_id, ev->product_id,
	       ev->manufacturer, ev->product, ev->serial,
	       ev->busnum, ev->devnum, ev->devpath,
	       speed_name(ev->speed), ev->max_power_ma, classes);
	fflush(stdout);
}

static void print_live_event_human(const struct usblogger_event *ev, bool color)
{
	char ts[32];
	struct tm tm_loc;
	time_t sec = (time_t)ev->real_tv_sec;
	char classes[256];
	const char *ev_badge;
	const char *ev_col;
	const char *act_badge;
	const char *act_col;

	localtime_r(&sec, &tm_loc);
	snprintf(ts, sizeof(ts), "%02d:%02d:%02d.%03lld",
		 tm_loc.tm_hour, tm_loc.tm_min, tm_loc.tm_sec,
		 (long long)(ev->real_tv_nsec / 1000000LL));

	format_class_breakdown(ev, classes, sizeof(classes));

	switch (ev->event_type) {
	case USBLOGGER_EVENT_DEVICE_ADD:
		ev_badge = "+ DEV_ADD";
		ev_col = C_GREEN;
		break;
	case USBLOGGER_EVENT_DEVICE_REMOVE:
		ev_badge = "- DEV_REM";
		ev_col = C_DIM;
		break;
	case USBLOGGER_EVENT_BUS_ADD:
		ev_badge = "+ BUS_ADD";
		ev_col = C_BLUE;
		break;
	case USBLOGGER_EVENT_BUS_REMOVE:
		ev_badge = "- BUS_REM";
		ev_col = C_DIM;
		break;
	default:
		ev_badge = "? UNKNOWN";
		ev_col = C_RESET;
		break;
	}

	if (ev->policy_action == USBLOGGER_ACTION_BLOCKED_POLICY) {
		act_badge = "BLOCKED";
		act_col = C_RED;
	} else if (ev->policy_action == USBLOGGER_ACTION_FLAGGED_BADUSB ||
		   (ev->flags & USBLOGGER_FLAG_BADUSB_ANOMALY)) {
		act_badge = "BADUSB!";
		act_col = C_YELLOW;
	} else {
		act_badge = "ALLOWED";
		act_col = C_CYAN;
	}

	const char *name = ev->product[0] ? ev->product :
			   (ev->manufacturer[0] ? ev->manufacturer : "N/A");

	if (color) {
		printf("%s%s%s %s%-9s%s %s[%-7s]%s %04x:%04x  %-26.26s  "
		       "bus=%d:%d path=%-8s %-11s %4umA  [%s]%s\n",
		       C_DIM, ts, C_RESET,
		       ev_col, ev_badge, C_RESET,
		       act_col, act_badge, C_RESET,
		       ev->vendor_id, ev->product_id,
		       name,
		       ev->busnum, ev->devnum, ev->devpath,
		       speed_name(ev->speed), ev->max_power_ma,
		       classes,
		       (ev->flags & USBLOGGER_FLAG_BADUSB_ANOMALY) ?
		       " \033[1;31m<-- HID/COMPOSITE ANOMALY\033[0m" : "");
	} else {
		printf("%s %-9s [%-7s] %04x:%04x  %-26.26s  "
		       "bus=%d:%d path=%-8s %-11s %4umA  [%s]%s\n",
		       ts, ev_badge, act_badge,
		       ev->vendor_id, ev->product_id,
		       name,
		       ev->busnum, ev->devnum, ev->devpath,
		       speed_name(ev->speed), ev->max_power_ma,
		       classes,
		       (ev->flags & USBLOGGER_FLAG_BADUSB_ANOMALY) ?
		       " <-- HID/COMPOSITE ANOMALY" : "");
	}
	fflush(stdout);
}

static int cmd_live(int argc, char **argv)
{
	bool json_out = false;
	bool use_color = isatty(STDOUT_FILENO) != 0;
	int fd;
	struct sigaction sa;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--json") == 0) {
			json_out = true;
			use_color = false;
		} else {
			fprintf(stderr, "Unknown option for 'live': %s\n", argv[i]);
			return EXIT_FAILURE;
		}
	}

	fd = open(DEFAULT_DEV_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "Failed to open %s: %s\n",
			DEFAULT_DEV_PATH, strerror(errno));
		return EXIT_FAILURE;
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handle_sigint;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	if (!json_out) {
		printf("%sStreaming live USB telemetry from %s (Ctrl+C to stop)...%s\n",
		       use_color ? C_BOLD : "", DEFAULT_DEV_PATH,
		       use_color ? C_RESET : "");
	}

	struct usblogger_event ev;
	while (keep_streaming) {
		ssize_t n = read(fd, &ev, sizeof(ev));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "Read error: %s\n", strerror(errno));
			close(fd);
			return EXIT_FAILURE;
		}
		if (n == 0)
			break;

		if ((size_t)n == sizeof(ev)) {
			if (json_out)
				print_live_event_json(&ev);
			else
				print_live_event_human(&ev, use_color);
		}
	}

	close(fd);
	return EXIT_SUCCESS;
}

static bool extract_json_string(const char *json, const char *key,
				char *out, size_t out_len)
{
	char pattern[64];
	const char *pos;
	size_t o = 0;

	snprintf(pattern, sizeof(pattern), "\"%s\":\"", key);
	pos = strstr(json, pattern);
	if (!pos) {
		if (out_len > 0)
			out[0] = '\0';
		return false;
	}
	pos += strlen(pattern);

	while (*pos && o + 1 < out_len) {
		if (*pos == '\\' && *(pos + 1) != '\0') {
			pos++;
			switch (*pos) {
			case 'n':
				out[o++] = '\n';
				break;
			case 'r':
				out[o++] = '\r';
				break;
			case 't':
				out[o++] = '\t';
				break;
			default:
				out[o++] = *pos;
				break;
			}
			pos++;
		} else if (*pos == '"') {
			break;
		} else {
			out[o++] = *pos++;
		}
	}
	out[o] = '\0';
	return true;
}

static uint64_t extract_json_uint(const char *json, const char *key)
{
	char pattern[64];
	const char *pos;

	snprintf(pattern, sizeof(pattern), "\"%s\":", key);
	pos = strstr(json, pattern);
	if (!pos)
		return 0;
	pos += strlen(pattern);
	return strtoull(pos, NULL, 10);
}

static int cmd_history(int argc, char **argv)
{
	size_t limit = 25;
	bool filter_vid_pid = false;
	uint16_t f_vid = 0;
	uint16_t f_pid = 0;
	bool blocked_only = false;
	const char *log_path = DEFAULT_LOG_PATH;
	bool use_color = isatty(STDOUT_FILENO) != 0;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) {
			limit = (size_t)strtoull(argv[++i], NULL, 10);
		} else if (strcmp(argv[i], "--vid-pid") == 0 && i + 1 < argc) {
			if (!parse_vid_pid(argv[++i], &f_vid, &f_pid)) {
				fprintf(stderr, "Invalid --vid-pid format (expected XXXX:YYYY)\n");
				return EXIT_FAILURE;
			}
			filter_vid_pid = true;
		} else if (strcmp(argv[i], "--blocked-only") == 0) {
			blocked_only = true;
		} else if (strcmp(argv[i], "--log-file") == 0 && i + 1 < argc) {
			log_path = argv[++i];
		} else {
			fprintf(stderr, "Unknown or incomplete option for 'history': %s\n",
				argv[i]);
			return EXIT_FAILURE;
		}
	}

	FILE *fp = fopen(log_path, "r");
	if (!fp) {
		fprintf(stderr, "Failed to open %s: %s\n",
			log_path, strerror(errno));
		return EXIT_FAILURE;
	}

	size_t cap = limit > 0 ? limit : 1024;
	char **ring = calloc(cap, sizeof(char *));
	if (!ring) {
		fclose(fp);
		return EXIT_FAILURE;
	}

	size_t matched = 0;
	char line[4096];
	char vid_s[16];
	char pid_s[16];
	char act_s[32];

	while (fgets(line, sizeof(line), fp)) {
		if (filter_vid_pid) {
			extract_json_string(line, "vid", vid_s, sizeof(vid_s));
			extract_json_string(line, "pid", pid_s, sizeof(pid_s));
			uint16_t v = (uint16_t)strtoul(vid_s, NULL, 16);
			uint16_t p = (uint16_t)strtoul(pid_s, NULL, 16);
			if (v != f_vid || p != f_pid)
				continue;
		}

		if (blocked_only) {
			extract_json_string(line, "action", act_s, sizeof(act_s));
			uint64_t flags = extract_json_uint(line, "flags");
			if (strcmp(act_s, "BLOCKED_POLICY") != 0 &&
			    strcmp(act_s, "FLAGGED_BADUSB") != 0 &&
			    (flags & USBLOGGER_FLAG_BADUSB_ANOMALY) == 0)
				continue;
		}

		if (limit == 0 && matched >= cap) {
			size_t new_cap = cap * 2;
			char **tmp = realloc(ring, new_cap * sizeof(char *));
			if (!tmp)
				break;
			memset(tmp + cap, 0, (new_cap - cap) * sizeof(char *));
			ring = tmp;
			cap = new_cap;
		}

		size_t slot = matched % cap;
		free(ring[slot]);
		ring[slot] = strdup(line);
		matched++;
	}
	fclose(fp);

	size_t count = matched < cap ? matched : cap;
	size_t start = matched > cap ? (matched % cap) : 0;

	if (count == 0) {
		printf("No matching historical events found in %s.\n", log_path);
		free(ring);
		return EXIT_SUCCESS;
	}

	printf("%s%-28s  %-17s  %-15s  %-9s  %-24s  %-10s  %s%s\n",
	       use_color ? C_BOLD : "",
	       "TIMESTAMP (UTC)", "EVENT", "ACTION", "VID:PID",
	       "PRODUCT", "PATH", "SPEED",
	       use_color ? C_RESET : "");

	for (size_t i = 0; i < count; i++) {
		const char *entry = ring[(start + i) % cap];
		char ts[40], ev[32], act[32], v[8], p[8], prod[64], path[32], spd[32];

		extract_json_string(entry, "timestamp", ts, sizeof(ts));
		extract_json_string(entry, "event", ev, sizeof(ev));
		extract_json_string(entry, "action", act, sizeof(act));
		extract_json_string(entry, "vid", v, sizeof(v));
		extract_json_string(entry, "pid", p, sizeof(p));
		extract_json_string(entry, "product", prod, sizeof(prod));
		extract_json_string(entry, "devpath", path, sizeof(path));
		extract_json_string(entry, "speed", spd, sizeof(spd));

		const char *col = "";
		if (use_color) {
			if (strcmp(act, "BLOCKED_POLICY") == 0)
				col = C_RED;
			else if (strcmp(act, "FLAGGED_BADUSB") == 0)
				col = C_YELLOW;
			else
				col = C_GREEN;
		}

		printf("%-28s  %-17s  %s%-15s%s  %4s:%4s  %-24.24s  %-10s  %s\n",
		       ts, ev, col, act, use_color ? C_RESET : "",
		       v, p, prod[0] ? prod : "N/A", path, spd);
	}

	for (size_t i = 0; i < cap; i++)
		free(ring[i]);
	free(ring);
	return EXIT_SUCCESS;
}

static int cmd_policy(int argc, char **argv)
{
	if (argc < 1) {
		fprintf(stderr,
			"Usage: usbloggerctl policy <mode [audit|allowlist|block_storage|hid_guard] | add <VID:PID> [SERIAL] | remove <VID:PID> [SERIAL] | list>\n");
		return EXIT_FAILURE;
	}

	int fd = open(DEFAULT_DEV_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "Failed to open %s: %s\n",
			DEFAULT_DEV_PATH, strerror(errno));
		return EXIT_FAILURE;
	}

	int ret = EXIT_SUCCESS;

	if (strcmp(argv[0], "mode") == 0) {
		if (argc == 1) {
			uint32_t m = 0;
			if (ioctl(fd, USBLOGGER_IOC_GET_MODE, &m) < 0) {
				perror("USBLOGGER_IOC_GET_MODE");
				ret = EXIT_FAILURE;
			} else {
				printf("Active enforcement mode: %s\n",
				       mode_name(m));
			}
		} else {
			uint32_t m = 0;
			if (!parse_mode_arg(argv[1], &m)) {
				fprintf(stderr,
					"Invalid mode '%s' (valid: audit, allowlist, block_storage, hid_guard)\n",
					argv[1]);
				ret = EXIT_FAILURE;
			} else if (ioctl(fd, USBLOGGER_IOC_SET_MODE, &m) < 0) {
				perror("USBLOGGER_IOC_SET_MODE");
				ret = EXIT_FAILURE;
			} else {
				printf("Enforcement mode set to: %s\n",
				       mode_name(m));
			}
		}
	} else if (strcmp(argv[0], "add") == 0 ||
		   strcmp(argv[0], "remove") == 0) {
		struct usblogger_allow_entry entry;
		bool is_add = (strcmp(argv[0], "add") == 0);

		if (argc < 2) {
			fprintf(stderr, "Usage: usbloggerctl policy %s <VID:PID> [SERIAL]\n",
				argv[0]);
			close(fd);
			return EXIT_FAILURE;
		}

		memset(&entry, 0, sizeof(entry));
		if (!parse_vid_pid(argv[1], &entry.vendor_id, &entry.product_id)) {
			fprintf(stderr, "Invalid VID:PID '%s' (expected hex XXXX:YYYY)\n",
				argv[1]);
			close(fd);
			return EXIT_FAILURE;
		}

		if (argc >= 3)
			snprintf(entry.serial, sizeof(entry.serial), "%s",
				 argv[2]);

		unsigned long req = is_add ? USBLOGGER_IOC_ADD_ALLOW :
					     USBLOGGER_IOC_DEL_ALLOW;
		if (ioctl(fd, req, &entry) < 0) {
			perror(is_add ? "USBLOGGER_IOC_ADD_ALLOW" :
					"USBLOGGER_IOC_DEL_ALLOW");
			ret = EXIT_FAILURE;
		} else {
			printf("%s allowlist rule: %04x:%04x%s%s\n",
			       is_add ? "Added" : "Removed",
			       entry.vendor_id, entry.product_id,
			       entry.serial[0] ? " serial=" : "",
			       entry.serial);
		}
	} else if (strcmp(argv[0], "list") == 0) {
		uint32_t m = 0;
		struct usblogger_allow_list *list = calloc(1, sizeof(*list));
		if (!list) {
			close(fd);
			return EXIT_FAILURE;
		}

		if (ioctl(fd, USBLOGGER_IOC_GET_MODE, &m) < 0 ||
		    ioctl(fd, USBLOGGER_IOC_LIST_ALLOW, list) < 0) {
			perror("ioctl");
			free(list);
			close(fd);
			return EXIT_FAILURE;
		}

		printf("Enforcement Mode : %s\n", mode_name(m));
		printf("Allowlist Entries: %u / %u\n",
		       list->count, list->capacity);
		for (uint32_t i = 0; i < list->count; i++) {
			printf("  [%3u] %04x:%04x  serial=%s\n",
			       i + 1,
			       list->entries[i].vendor_id,
			       list->entries[i].product_id,
			       list->entries[i].serial[0] ?
			       list->entries[i].serial : "<any>");
		}
		free(list);
	} else {
		fprintf(stderr, "Unknown policy subcommand '%s'\n", argv[0]);
		ret = EXIT_FAILURE;
	}

	close(fd);
	return ret;
}

static bool is_daemon_running(void)
{
	int rc = system("pgrep -x usbloggerd >/dev/null 2>&1");
	return rc == 0;
}

static int cmd_status(void)
{
	struct stat st_mod;
	bool mod_loaded = (stat("/sys/module/usb_logger", &st_mod) == 0);
	bool daemon_up = is_daemon_running();
	bool use_color = isatty(STDOUT_FILENO) != 0;

	printf("%sUSB Telemetry & Security Enforcement Status%s\n",
	       use_color ? C_BOLD : "", use_color ? C_RESET : "");
	printf("-------------------------------------------\n");
	printf("Kernel Module     : %s%s%s\n",
	       use_color ? (mod_loaded ? C_GREEN : C_RED) : "",
	       mod_loaded ? "LOADED (usb_logger)" : "NOT LOADED",
	       use_color ? C_RESET : "");
	printf("Userspace Daemon  : %s%s%s\n",
	       use_color ? (daemon_up ? C_GREEN : C_YELLOW) : "",
	       daemon_up ? "ACTIVE (usbloggerd)" : "INACTIVE",
	       use_color ? C_RESET : "");

	if (!mod_loaded)
		return EXIT_FAILURE;

	int fd = open(DEFAULT_DEV_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "Cannot query %s: %s\n",
			DEFAULT_DEV_PATH, strerror(errno));
		return EXIT_FAILURE;
	}

	struct usblogger_status st;
	if (ioctl(fd, USBLOGGER_IOC_GET_STATUS, &st) < 0) {
		perror("USBLOGGER_IOC_GET_STATUS");
		close(fd);
		return EXIT_FAILURE;
	}
	close(fd);

	double util_pct = st.kfifo_capacity > 0 ?
			  (100.0 * (double)st.kfifo_used /
			   (double)st.kfifo_capacity) : 0.0;

	printf("ABI Version       : v%u\n", st.abi_version);
	printf("Enforcement Mode  : %s\n", mode_name(st.policy_mode));
	printf("Allowlist Rules   : %u / %u\n",
	       st.allowlist_count, USBLOGGER_MAX_ALLOWLIST);
	printf("Active Readers    : %u\n", st.active_clients);
	printf("kfifo Utilization : %u / %u slots (%.1f%%)\n",
	       st.kfifo_used, st.kfifo_capacity, util_pct);
	printf("Total Events      : %llu\n", (unsigned long long)st.total_events);
	printf("Blocked Events    : %llu\n", (unsigned long long)st.blocked_events);
	printf("BadUSB Flagged    : %llu\n", (unsigned long long)st.flagged_events);
	printf("Dropped Events    : %llu\n", (unsigned long long)st.dropped_events);

	return EXIT_SUCCESS;
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s <command> [options]\n\n"
		"Commands:\n"
		"  live [--json]\n"
		"  history [--limit N] [--vid-pid XXXX:YYYY] [--blocked-only] [--log-file PATH]\n"
		"  policy <mode [audit|allowlist|block_storage|hid_guard] | add <VID:PID> [SERIAL] | remove <VID:PID> [SERIAL] | list>\n"
		"  status\n",
		prog);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		print_usage(argv[0]);
		return EXIT_FAILURE;
	}

	if (strcmp(argv[1], "live") == 0)
		return cmd_live(argc - 2, argv + 2);
	if (strcmp(argv[1], "history") == 0)
		return cmd_history(argc - 2, argv + 2);
	if (strcmp(argv[1], "policy") == 0)
		return cmd_policy(argc - 2, argv + 2);
	if (strcmp(argv[1], "status") == 0)
		return cmd_status();

	print_usage(argv[0]);
	return EXIT_FAILURE;
}
