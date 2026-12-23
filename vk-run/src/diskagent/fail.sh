#!/bin/sh
# fail <reason>
#
# Reports on the serial console that the installation failed, on one line. vk then ends the
# installer and shows the reason.

reason=$(printf '%s' "$*" | tr '\n' ' ')
printf '\nvirtkit: the installation failed: %s\n' "${reason:-no reason given}" >/dev/ttyS0
exit 1
