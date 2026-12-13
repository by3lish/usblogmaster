#!/bin/sh
# /etc/usblogger/on_alert.sh
# Non-blocking alert hook invoked asynchronously by usbloggerd on policy violations
# or BadUSB anomalies. Receives sanitized metadata via USBLOGGER_* environment variables.

logger -t usblogger-alert -p daemon.alert \
    "USB Security Alert: action=${USBLOGGER_ACTION} event=${USBLOGGER_EVENT} vid_pid=${USBLOGGER_VID}:${USBLOGGER_PID} product='${USBLOGGER_PRODUCT}' path=${USBLOGGER_DEVPATH} flags=${USBLOGGER_FLAGS}"

exit 0
