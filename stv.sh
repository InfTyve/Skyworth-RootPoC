
cat /proc/cmdline | tr ' ' '\n' | grep -E "avb|verity|verifiedbootstate"
