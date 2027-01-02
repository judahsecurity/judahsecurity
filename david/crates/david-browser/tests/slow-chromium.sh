#!/bin/sh
# A Chromium that starts late, as on a cold disk.
sleep 17
exec "$REAL_CHROMIUM" "$@"
