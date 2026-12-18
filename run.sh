#!/bin/bash
# autosub/run.sh — یک چرخهٔ کامل: جمع‌آوری → تست → انتشار. با flock بدون هم‌پوشانی.
cd /root/autosub || exit 1
exec 9>work/run.lock
exec >> logs/run.log 2>&1
echo "=== run $(date '+%F %T') ==="
if ! flock -n 9; then
  echo "another run active, skip"
  exit 1
fi
python3 collect.py && python3 probe.py && python3 publish.py
rc=$?
echo "=== end rc=$rc $(date '+%F %T') ==="
# کوچک نگه‌داشتن لاگ
if [ -f logs/run.log ]; then
  sz=$(stat -c%s logs/run.log)
  if [ "$sz" -gt 2000000 ]; then
    tail -c 500000 logs/run.log > logs/run.log.tmp
    mv logs/run.log.tmp logs/run.log
  fi
fi
exit $rc
