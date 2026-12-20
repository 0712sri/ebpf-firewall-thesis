#!/usr/bin/env bash
# scripts/fw_clock.sh — fix the CPU clock of casual-lamb for one run, and put it back afterwards.
# Only for the fixed-clock experiment (Patrik, 20 Dec: "CPU frequency sensitivity"), and only with
# his OK. Normally the clock follows the load (governor schedutil, 1.6-3.5 GHz).
#
# Usage: sudo bash scripts/fw_clock.sh fix <kHz>   # every core runs at <kHz> (min = max = kHz, no turbo)
#        sudo bash scripts/fw_clock.sh reset       # back to what was saved by "fix"
#        sudo bash scripts/fw_clock.sh show        # governor, min/max and current clock of every core
#
# "fix" saves the original governor, min and max of every core (and the turbo setting) in
# /run/fw_clock.saved before it changes anything; "reset" restores exactly that and removes the file.
# fwexp.sh calls "fix" when CLOCK_KHZ is set and always "reset" when the run ends, also on error.
set -euo pipefail
SAVE=/run/fw_clock.saved
CPUS=$(ls -d /sys/devices/system/cpu/cpu[0-9]* | grep -oP 'cpu\K[0-9]+$' | sort -n)
f() { echo "/sys/devices/system/cpu/cpu$1/cpufreq/$2"; }
BOOST=/sys/devices/system/cpu/cpufreq/boost                 # acpi-cpufreq
NOTURBO=/sys/devices/system/cpu/intel_pstate/no_turbo       # intel_pstate

show() {
    for c in $CPUS; do
        echo "cpu$c governor=$(cat "$(f "$c" scaling_governor)") min=$(cat "$(f "$c" scaling_min_freq)")" \
             "max=$(cat "$(f "$c" scaling_max_freq)") cur=$(cat "$(f "$c" scaling_cur_freq)")"
    done
    [ -r "$BOOST" ] && echo "boost=$(cat "$BOOST")"
    [ -r "$NOTURBO" ] && echo "no_turbo=$(cat "$NOTURBO")"
    return 0
}

case "${1:-}" in
    fix)
        KHZ=${2:?kHz, e.g. 2000000}
        lo=$(cat "$(f 0 cpuinfo_min_freq)"); hi=$(cat "$(f 0 cpuinfo_max_freq)")
        [ "$KHZ" -ge "$lo" ] && [ "$KHZ" -le "$hi" ] || { echo "clock $KHZ kHz outside $lo..$hi"; exit 1; }
        if [ ! -f "$SAVE" ]; then                            # keep the first saved state (true original)
            { for c in $CPUS; do
                  echo "$c $(cat "$(f "$c" scaling_governor)") $(cat "$(f "$c" scaling_min_freq)") $(cat "$(f "$c" scaling_max_freq)")"
              done
              [ -r "$BOOST" ] && echo "boost $(cat "$BOOST")"
              [ -r "$NOTURBO" ] && echo "no_turbo $(cat "$NOTURBO")"; } > "$SAVE"
        fi
        [ -w "$BOOST" ] && echo 0 > "$BOOST"
        [ -w "$NOTURBO" ] && echo 1 > "$NOTURBO"
        for c in $CPUS; do
            g=$(f "$c" scaling_governor)
            grep -qw performance "$(f "$c" scaling_available_governors)" 2>/dev/null && echo performance > "$g"
            # order matters: lower min first if needed, then max, then min
            echo "$lo" > "$(f "$c" scaling_min_freq)"
            echo "$KHZ" > "$(f "$c" scaling_max_freq)"
            echo "$KHZ" > "$(f "$c" scaling_min_freq)"
        done
        echo "clock fixed at $KHZ kHz (saved original in $SAVE)"; show
        ;;
    reset)
        [ -f "$SAVE" ] || { echo "clock: nothing to reset"; exit 0; }
        while read -r c gov mn mx; do
            case "$c" in
                boost) [ -w "$BOOST" ] && echo "$gov" > "$BOOST" ;;
                no_turbo) [ -w "$NOTURBO" ] && echo "$gov" > "$NOTURBO" ;;
                *) echo "$(cat "$(f "$c" cpuinfo_min_freq)")" > "$(f "$c" scaling_min_freq)"
                   echo "$mx" > "$(f "$c" scaling_max_freq)"
                   echo "$mn" > "$(f "$c" scaling_min_freq)"
                   echo "$gov" > "$(f "$c" scaling_governor)" ;;
            esac
        done < "$SAVE"
        rm -f "$SAVE"
        echo "clock reset to the saved original"; show
        ;;
    show) show ;;
    *) echo "Usage: $0 fix <kHz> | reset | show"; exit 1 ;;
esac
