#!/system/bin/sh

set -e

rm -rf /data/system_de/0/.rz
rm -rf /data/adb/rezygisk

rm -f /data/adb/service.d/rezygisk.sh
rm -f /data/adb/late-load.d/rezygisk.sh

# INFO: Only removes if dir is empty
rmdir /data/adb/service.d

exit 0
