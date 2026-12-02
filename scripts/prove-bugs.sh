#!/usr/bin/env bash
# Prove each planted bug is caught by the test written for it: switch the bug on, run the
# whole suite, and require that exactly that test fails. Needs Docker (Testcontainers).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

declare -A EXPECTED=(
  [no-audience]="aTokenForAnotherApplicationIsRejected"
  [long-clock-skew]="anExpiredTokenIsRejected"
  [alg-confusion]="anHs256TokenSignedWithThePublicKeyIsRejected"
  [no-scope-check]="aReadOnlyClientCannotWrite"
  [wildcard-redirect]="anotherPageOnTheSameSiteIsRejected"
)

failures=0
echo "| Bug | Result |"
echo "|---|---|"
for bug in no-audience long-clock-skew alg-confusion no-scope-check wildcard-redirect; do
  rm -rf target/surefire-reports
  if APP_BUGS=$bug scripts/mvn-retry.sh -q test > "/tmp/prove-$bug.log" 2>&1; then
    echo "| \`$bug\` | **missed**: every test passed |"
    failures=$((failures + 1))
    continue
  fi
  if detail=$(python3 scripts/check_report.py target/surefire-reports "${EXPECTED[$bug]}"); then
    echo "| \`$bug\` | caught${detail#*caught} |"
  else
    echo "| \`$bug\` | **wrong tests failed** |"
    echo "$detail" >&2
    failures=$((failures + 1))
  fi
done
exit $((failures > 0))
