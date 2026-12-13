# Build system for Linux USB Telemetry & Security Enforcement Suite

PKG_NAME    := usb_logger
PKG_VERSION := 1.0.0

KDIR        ?= /lib/modules/$(shell uname -r)/build
PREFIX      ?= /usr
SBINDIR     := $(PREFIX)/sbin
BINDIR      := $(PREFIX)/bin
SYSCONFDIR  := /etc
LOGDIR      := /var/log/usblogger
DKMS_SRC    := /usr/src/$(PKG_NAME)-$(PKG_VERSION)

CC          ?= gcc
CFLAGS      := -std=c11 -Wall -Wextra -Wpedantic -O2 -fstack-protector-strong \
               -D_FORTIFY_SOURCE=2 -Iinclude
LDFLAGS     := -Wl,-z,relro,-z,now

DAEMON_BIN  := userspace/usbloggerd
CLI_BIN     := userspace/usbloggerctl
KMOD_OBJ    := kernel/usb_logger.ko

.PHONY: all kernel userspace clean install uninstall dkms-install dkms-uninstall

all: kernel userspace

kernel:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel modules

userspace: $(DAEMON_BIN) $(CLI_BIN)

$(DAEMON_BIN): userspace/usbloggerd.c include/usblogger_abi.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

$(CLI_BIN): userspace/usbloggerctl.c include/usblogger_abi.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel clean
	rm -f $(DAEMON_BIN) $(CLI_BIN)

install: all
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel modules_install
	depmod -a
	getent group usblogger >/dev/null || groupadd -r usblogger
	install -d -m 0755 $(DESTDIR)$(SBINDIR) $(DESTDIR)$(BINDIR)
	install -d -m 0750 -o root -g usblogger $(DESTDIR)$(SYSCONFDIR)/usblogger
	install -d -m 0750 -o root -g usblogger $(DESTDIR)$(LOGDIR)
	install -m 0755 $(DAEMON_BIN) $(DESTDIR)$(SBINDIR)/usbloggerd
	install -m 0755 $(CLI_BIN) $(DESTDIR)$(BINDIR)/usbloggerctl
	@if [ ! -f $(DESTDIR)$(SYSCONFDIR)/usblogger/usblogger.conf ]; then \
		install -m 0640 -o root -g usblogger packaging/usblogger.conf \
			$(DESTDIR)$(SYSCONFDIR)/usblogger/usblogger.conf; \
	fi
	@if [ ! -f $(DESTDIR)$(SYSCONFDIR)/usblogger/on_alert.sh ]; then \
		install -m 0750 -o root -g usblogger packaging/on_alert.sh \
			$(DESTDIR)$(SYSCONFDIR)/usblogger/on_alert.sh; \
	fi
	install -D -m 0644 packaging/99-usblogger.rules \
		$(DESTDIR)/etc/udev/rules.d/99-usblogger.rules
	install -D -m 0644 packaging/modules-load.conf \
		$(DESTDIR)/etc/modules-load.d/usb_logger.conf
	install -D -m 0644 packaging/usbloggerd.service \
		$(DESTDIR)/etc/systemd/system/usbloggerd.service
	udevadm control --reload-rules || true
	systemctl daemon-reload || true

uninstall:
	systemctl stop usbloggerd.service || true
	systemctl disable usbloggerd.service || true
	rmmod usb_logger || true
	rm -f $(DESTDIR)$(SBINDIR)/usbloggerd $(DESTDIR)$(BINDIR)/usbloggerctl
	rm -f $(DESTDIR)/etc/udev/rules.d/99-usblogger.rules
	rm -f $(DESTDIR)/etc/modules-load.d/usb_logger.conf
	rm -f $(DESTDIR)/etc/systemd/system/usbloggerd.service
	rm -f /lib/modules/$(shell uname -r)/extra/usb_logger.ko*
	depmod -a
	udevadm control --reload-rules || true
	systemctl daemon-reload || true

dkms-install: userspace
	getent group usblogger >/dev/null || groupadd -r usblogger
	rm -rf $(DKMS_SRC)
	install -d -m 0755 $(DKMS_SRC)/include $(DKMS_SRC)/kernel
	install -m 0644 dkms.conf $(DKMS_SRC)/dkms.conf
	install -m 0644 include/usblogger_abi.h $(DKMS_SRC)/include/usblogger_abi.h
	install -m 0644 kernel/Kbuild $(DKMS_SRC)/kernel/Kbuild
	install -m 0644 kernel/usb_logger.c $(DKMS_SRC)/kernel/usb_logger.c
	dkms add -m $(PKG_NAME) -v $(PKG_VERSION)
	dkms build -m $(PKG_NAME) -v $(PKG_VERSION)
	dkms install -m $(PKG_NAME) -v $(PKG_VERSION)
	install -d -m 0755 $(DESTDIR)$(SBINDIR) $(DESTDIR)$(BINDIR)
	install -d -m 0750 -o root -g usblogger $(DESTDIR)$(SYSCONFDIR)/usblogger
	install -d -m 0750 -o root -g usblogger $(DESTDIR)$(LOGDIR)
	install -m 0755 $(DAEMON_BIN) $(DESTDIR)$(SBINDIR)/usbloggerd
	install -m 0755 $(CLI_BIN) $(DESTDIR)$(BINDIR)/usbloggerctl
	@if [ ! -f $(DESTDIR)$(SYSCONFDIR)/usblogger/usblogger.conf ]; then \
		install -m 0640 -o root -g usblogger packaging/usblogger.conf \
			$(DESTDIR)$(SYSCONFDIR)/usblogger/usblogger.conf; \
	fi
	@if [ ! -f $(DESTDIR)$(SYSCONFDIR)/usblogger/on_alert.sh ]; then \
		install -m 0750 -o root -g usblogger packaging/on_alert.sh \
			$(DESTDIR)$(SYSCONFDIR)/usblogger/on_alert.sh; \
	fi
	install -D -m 0644 packaging/99-usblogger.rules \
		$(DESTDIR)/etc/udev/rules.d/99-usblogger.rules
	install -D -m 0644 packaging/modules-load.conf \
		$(DESTDIR)/etc/modules-load.d/usb_logger.conf
	install -D -m 0644 packaging/usbloggerd.service \
		$(DESTDIR)/etc/systemd/system/usbloggerd.service
	udevadm control --reload-rules || true
	systemctl daemon-reload || true

dkms-uninstall:
	systemctl stop usbloggerd.service || true
	systemctl disable usbloggerd.service || true
	rmmod usb_logger || true
	dkms remove -m $(PKG_NAME) -v $(PKG_VERSION) --all || true
	rm -rf $(DKMS_SRC)
	rm -f $(DESTDIR)$(SBINDIR)/usbloggerd $(DESTDIR)$(BINDIR)/usbloggerctl
	rm -f $(DESTDIR)/etc/udev/rules.d/99-usblogger.rules
	rm -f $(DESTDIR)/etc/modules-load.d/usb_logger.conf
	rm -f $(DESTDIR)/etc/systemd/system/usbloggerd.service
	udevadm control --reload-rules || true
	systemctl daemon-reload || true
