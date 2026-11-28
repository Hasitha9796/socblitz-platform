#!/usr/bin/env bash
# Feeds every line of patch-events.json through wazuh-logtest and checks the
# rule that fires. Expected ids are in the same order as the file.
cd "$(dirname "$0")"
expected=(100801 100802 100803 100804 100805 100806 100807 100808 100810 100809 100811 100812 100813 100814 100815 100816)
i=0; fail=0
while IFS= read -r line; do
  out="$(printf '%s\n' "$line" | sudo /var/ossec/bin/wazuh-logtest 2>&1)"
  got="$(printf '%s\n' "$out" | grep -E "^[[:space:]]+id:" | tr -dc '0-9')"
  lvl="$(printf '%s\n' "$out" | grep -E "^[[:space:]]+level:" | tr -dc '0-9')"
  if [[ "$got" == "${expected[$i]}" ]]; then echo "ok    ${got} (level ${lvl})"; else echo "FAIL  expected ${expected[$i]} got '${got}'"; fail=1; fi
  i=$((i+1))
done < patch-events.json
exit $fail
