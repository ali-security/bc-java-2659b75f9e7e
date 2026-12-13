#!/bin/bash
# Runs one leg of the bc-java test suite on Travis (JDK 21, Gradle wrapper 8.8)
# and prints the per-task test summary as the last output of the job.
set -euo pipefail
set -f

leg="$1"
export JAVA_TOOL_OPTIONS=-Dfile.encoding=UTF8

case "$leg" in
  core-pqc)     tasks=(:core:test --tests 'org.bouncycastle.pqc.*') ;;
  core-other)   tasks=(:core:test '-PexcludeTests=org.bouncycastle.pqc.*') ;;
  prov)         tasks=(:prov:test) ;;
  util-pkix-pg) tasks=(:util:test :pkix:test :pg:test) ;;
  *) echo "unknown leg: $leg" >&2; exit 2 ;;
esac

rm -f build/seal-test-summary.txt

# Travis kills a job after 10 minutes without output; some AllTests suites run longer.
( while true; do sleep 300; echo "[seal keepalive] $(date -u +%H:%M:%S)"; done ) &
keepalive=$!

rc=0
./gradlew --no-daemon --console=plain -s --init-script ci/seal-init.gradle "${tasks[@]}" || rc=$?

kill "$keepalive" 2>/dev/null || true

echo "===================== SEAL TEST REPORT ($leg) ====================="
if [ -f build/seal-test-summary.txt ]; then
  cat build/seal-test-summary.txt
else
  echo "no test summary was written"
fi
echo "gradle exit code: $rc"
exit "$rc"
