#!/usr/bin/env bash
set -o pipefail

RESULTS="$HOME/AdvancedCrypto/results/baseline"
mkdir -p "$RESULTS"

passed=0
failed=0

for config in "2 2 3" "3 2 3" "4 4 4" "16 16 16" "64 64 64"
do
    name=$(echo "$config" | tr ' ' '_')

    for i in $(seq 1 30)
    do
        log="$RESULTS/${name}_run_${i}.txt"

        if ./xtest $config 2>&1 | sed '/^seed = /d' > "$log" \
            && grep -q "Verify OK" "$log" \
            && ! grep -q "FAIL:" "$log"
        then
            echo "[$config] Run $i/30 - PASS"
            passed=$((passed + 1))
        else
            echo "[$config] Run $i/30 - FAIL"
            failed=$((failed + 1))
        fi
    done
done

echo "=========================="
echo "Total tests: $((passed + failed))"
echo "Passed: $passed"
echo "Failed: $failed"
echo "=========================="
