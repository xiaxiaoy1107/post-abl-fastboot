#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_WIN="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_WIN}/output"

CLEAN_BUILD="${CLEAN_BUILD:-1}"
DRY_RUN=0
QUIET=0
ERROR_POLICY="fail-fast"
LIST_TARGETS=0
RAW_TARGET_ARGS=()

usage() {
    cat <<EOF
Usage: $(basename "$0") --target <t1,t2,...> [options]

Targets (comma-separated):
  <soc>/<device>         Build a specific device firmware (e.g. sm8750/lenovo-tb522)
  ota_module             Build the Android OTA Bridge module (always CLEAN)
  all_devices            Build firmware for all configured devices
  all                    Build all configured devices and ota_module

Rules:
  - Passing no target shows this help message without building anything.
  - 'all' cannot be combined with any other target.
  - 'all_devices' cannot be combined with specific <soc>/<device> targets.
  - Device firmware targets are always built before ota_module (serially).

Options:
  --target <list>        Comma-separated target list (required to build)
  --clean                Clean build for device targets (default, CLEAN_BUILD=1)
  --incremental          Incremental build for device targets (CLEAN_BUILD=0; ota_module is always CLEAN)
  --dry-run              Expand targets and print execution plan table without building
  --quiet                Suppress internal build output on stdout/stderr (logs are always saved;
                         failed targets report their log file location)
  --fail-fast            Stop immediately when any target fails (default)
  --ignore-errors        Continue building remaining targets on failure, then exit 1 if any failed
  --list-targets         List all available targets and exit
  -h, --help             Show this help message
EOF
}

trim_ws() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "${s}"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --target)
            if [ "$#" -lt 2 ]; then
                echo "ERROR: --target requires a comma-separated target list." >&2
                exit 2
            fi
            if [[ "$2" == -* ]]; then
                echo "ERROR: --target requires a target value, got option '$2'." >&2
                exit 2
            fi
            RAW_TARGET_ARGS+=("$2")
            shift 2
            ;;
        --target=*)
            RAW_TARGET_ARGS+=("${1#--target=}")
            shift
            ;;
        --list-targets)
            LIST_TARGETS=1
            shift
            ;;
        --clean)
            CLEAN_BUILD=1
            shift
            ;;
        --incremental)
            CLEAN_BUILD=0
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --quiet)
            QUIET=1
            shift
            ;;
        --fail-fast)
            ERROR_POLICY="fail-fast"
            shift
            ;;
        --ignore-errors)
            ERROR_POLICY="ignore-errors"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --device|--device=*)
            echo "ERROR: Unknown argument: $1 (use --target <t1,t2,...> instead, or call scripts/build_device.sh directly)." >&2
            usage >&2
            exit 2
            ;;
        --list-devices)
            echo "ERROR: Unknown argument: $1 (use --list-targets instead)." >&2
            usage >&2
            exit 2
            ;;
        *)
            echo "ERROR: Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

AVAILABLE_DEVICES=()
while IFS= read -r dev; do
    dev="$(trim_ws "${dev}")"
    if [ -n "${dev}" ]; then
        AVAILABLE_DEVICES+=("${dev}")
    fi
done < <(python3 "${SCRIPT_DIR}/device_config.py" --list)

if [ "${LIST_TARGETS}" -eq 1 ]; then
    if [ "${#AVAILABLE_DEVICES[@]}" -gt 0 ]; then
        printf '%s\n' "${AVAILABLE_DEVICES[@]}"
    fi
    printf '%s\n' "ota_module" "all_devices" "all"
    exit 0
fi

# Parse comma-separated targets across all --target occurrences.
PARSED_TOKENS=()
NON_EMPTY_TARGET_ARG_SEEN=0
if [ "${#RAW_TARGET_ARGS[@]}" -gt 0 ]; then
    for raw_arg in "${RAW_TARGET_ARGS[@]}"; do
        trimmed_arg="$(trim_ws "${raw_arg}")"
        if [ -z "${trimmed_arg}" ]; then
            continue
        fi
        NON_EMPTY_TARGET_ARG_SEEN=1
        # Split strictly on commas without dropping trailing empty items.
        rest="${trimmed_arg}"
        while :; do
            if [[ "${rest}" == *,* ]]; then
                part="${rest%%,*}"
                rest="${rest#*,}"
                tok="$(trim_ws "${part}")"
                if [ -z "${tok}" ]; then
                    echo "ERROR: Empty target entry in --target list '${raw_arg}'." >&2
                    exit 1
                fi
                PARSED_TOKENS+=("${tok}")
            else
                tok="$(trim_ws "${rest}")"
                if [ -z "${tok}" ]; then
                    echo "ERROR: Empty target entry in --target list '${raw_arg}'." >&2
                    exit 1
                fi
                PARSED_TOKENS+=("${tok}")
                break
            fi
        done
    done
fi

if [ "${NON_EMPTY_TARGET_ARG_SEEN}" -eq 0 ] || [ "${#PARSED_TOKENS[@]}" -eq 0 ]; then
    usage
    exit 0
fi

declare -A DEVICE_MAP=()
if [ "${#AVAILABLE_DEVICES[@]}" -gt 0 ]; then
    for dev in "${AVAILABLE_DEVICES[@]}"; do
        DEVICE_MAP["${dev}"]=1
    done
fi

HAS_ALL=0
HAS_ALL_DEVICES=0
HAS_OTA=0
HAS_SPECIFIC_DEVICE=0
REQUESTED_DEVICES=()
declare -A REQUESTED_DEVICE_SEEN=()
OTHER_WITH_ALL=()
declare -A OTHER_WITH_ALL_SEEN=()

for tok in "${PARSED_TOKENS[@]}"; do
    case "${tok}" in
        all)
            HAS_ALL=1
            ;;
        all_devices)
            HAS_ALL_DEVICES=1
            if [ -z "${OTHER_WITH_ALL_SEEN[${tok}]+x}" ]; then
                OTHER_WITH_ALL+=("${tok}")
                OTHER_WITH_ALL_SEEN["${tok}"]=1
            fi
            ;;
        ota_module)
            HAS_OTA=1
            if [ -z "${OTHER_WITH_ALL_SEEN[${tok}]+x}" ]; then
                OTHER_WITH_ALL+=("${tok}")
                OTHER_WITH_ALL_SEEN["${tok}"]=1
            fi
            ;;
        *)
            if [ -n "${DEVICE_MAP[${tok}]+x}" ]; then
                HAS_SPECIFIC_DEVICE=1
                if [ -z "${REQUESTED_DEVICE_SEEN[${tok}]+x}" ]; then
                    REQUESTED_DEVICES+=("${tok}")
                    REQUESTED_DEVICE_SEEN["${tok}"]=1
                fi
                if [ -z "${OTHER_WITH_ALL_SEEN[${tok}]+x}" ]; then
                    OTHER_WITH_ALL+=("${tok}")
                    OTHER_WITH_ALL_SEEN["${tok}"]=1
                fi
            else
                echo "ERROR: Unknown build target '${tok}'. Run '$(basename "$0") --list-targets' to see available targets." >&2
                exit 1
            fi
            ;;
    esac
done

join_by_comma() {
    local IFS=","
    printf '%s' "$*"
}

if [ "${HAS_ALL}" -eq 1 ] && [ "${#OTHER_WITH_ALL[@]}" -gt 0 ]; then
    echo "ERROR: Conflicting targets: 'all' cannot be combined with any other target ($(join_by_comma "${OTHER_WITH_ALL[@]}")). Use '--target all' alone." >&2
    exit 1
fi

if [ "${HAS_ALL_DEVICES}" -eq 1 ] && [ "${HAS_SPECIFIC_DEVICE}" -eq 1 ]; then
    echo "ERROR: Conflicting targets: 'all_devices' cannot be combined with specific device target(s) ($(join_by_comma "${REQUESTED_DEVICES[@]}")). Use '--target all_devices' (optionally with ',ota_module') instead." >&2
    exit 1
fi

# Flatten targets in execution order: device firmware first, then ota_module.
RESOLVED_TARGETS=()
RESOLVED_KINDS=()

if [ "${HAS_ALL}" -eq 1 ] || [ "${HAS_ALL_DEVICES}" -eq 1 ]; then
    if [ "${#AVAILABLE_DEVICES[@]}" -eq 0 ]; then
        echo "ERROR: No configured devices found under config/devices/." >&2
        exit 1
    fi
    for dev in "${AVAILABLE_DEVICES[@]}"; do
        RESOLVED_TARGETS+=("${dev}")
        RESOLVED_KINDS+=("device")
    done
elif [ "${#REQUESTED_DEVICES[@]}" -gt 0 ]; then
    for dev in "${REQUESTED_DEVICES[@]}"; do
        RESOLVED_TARGETS+=("${dev}")
        RESOLVED_KINDS+=("device")
    done
fi

if [ "${HAS_ALL}" -eq 1 ] || [ "${HAS_OTA}" -eq 1 ]; then
    RESOLVED_TARGETS+=("ota_module")
    RESOLVED_KINDS+=("ota_module")
fi

DEVICE_MODE_LABEL="CLEAN"
DEVICE_MODE_FLAG="--clean"
if [ "${CLEAN_BUILD}" -eq 0 ]; then
    DEVICE_MODE_LABEL="INCREMENTAL"
    DEVICE_MODE_FLAG="--incremental"
fi

if [ "${DRY_RUN}" -eq 1 ]; then
    total="${#RESOLVED_TARGETS[@]}"
    order_w=5
    if [ "${#total}" -gt "${order_w}" ]; then
        order_w="${#total}"
    fi
    order_w=$((order_w + 2))

    target_w=6
    for t in "${RESOLVED_TARGETS[@]}"; do
        if [ "${#t}" -gt "${target_w}" ]; then
            target_w="${#t}"
        fi
    done
    target_w=$((target_w + 2))

    printf "%-${order_w}s%-${target_w}s%s\n" "ORDER" "TARGET" "MODE"
    for i in "${!RESOLVED_TARGETS[@]}"; do
        idx=$((i + 1))
        t="${RESOLVED_TARGETS[$i]}"
        kind="${RESOLVED_KINDS[$i]}"
        if [ "${kind}" = "ota_module" ]; then
            m="CLEAN"
        else
            m="${DEVICE_MODE_LABEL}"
        fi
        printf "%-${order_w}s%-${target_w}s%s\n" "${idx}" "${t}" "${m}"
    done
    exit 0
fi

RUN_ID="$(date '+%Y%m%d_%H%M%S')_$$"
LOG_DIR="${OUT_DIR}/logs/${RUN_ID}"
mkdir -p "${LOG_DIR}"

TOTAL="${#RESOLVED_TARGETS[@]}"
SUCCEEDED_TARGETS=()
FAILED_TARGETS=()
FAILED_CODES=()
FAILED_LOGS=()

for i in "${!RESOLVED_TARGETS[@]}"; do
    idx=$((i + 1))
    target="${RESOLVED_TARGETS[$i]}"
    kind="${RESOLVED_KINDS[$i]}"
    log_name="${target//\//_}.log"
    log_file="${LOG_DIR}/${log_name}"

    if [ "${kind}" = "ota_module" ]; then
        mode_label="CLEAN"
        cmd=(bash "${REPO_WIN}/android_ota/build_module.sh")
    else
        mode_label="${DEVICE_MODE_LABEL}"
        cmd=(bash "${SCRIPT_DIR}/build_device.sh" --device "${target}" "${DEVICE_MODE_FLAG}")
    fi

    echo "[${idx}/${TOTAL}] Building ${target} (${mode_label})..."
    start_ts="$(date +%s)"

    if [ "${QUIET}" -eq 1 ]; then
        set +e
        "${cmd[@]}" >"${log_file}" 2>&1
        rc=$?
        set -e
    else
        set +e
        "${cmd[@]}" 2>&1 | tee "${log_file}"
        rc="${PIPESTATUS[0]}"
        set -e
    fi

    elapsed=$(( $(date +%s) - start_ts ))

    if [ "${rc}" -eq 0 ]; then
        SUCCEEDED_TARGETS+=("${target}")
        echo "[OK] ${target} (${mode_label}, ${elapsed}s)"
    else
        FAILED_TARGETS+=("${target}")
        FAILED_CODES+=("${rc}")
        FAILED_LOGS+=("${log_file}")
        echo "[FAIL] ${target} (${mode_label}, exit=${rc}, ${elapsed}s)" >&2
        if [ "${QUIET}" -eq 1 ] && [ -s "${log_file}" ]; then
            echo "Build output for failed target '${target}':" >&2
            tail -n 40 "${log_file}" >&2
        fi
        echo "ERROR: Target '${target}' failed (exit=${rc}). Inspect full log at: ${log_file}" >&2

        if [ "${ERROR_POLICY}" = "fail-fast" ]; then
            echo "Stopping immediately due to --fail-fast policy." >&2
            exit 1
        fi
    fi
done

if [ "${#FAILED_TARGETS[@]}" -gt 0 ]; then
    echo "=== BUILD DISPATCH FAILED (${#SUCCEEDED_TARGETS[@]}/${TOTAL} succeeded, ${#FAILED_TARGETS[@]} failed) ===" >&2
    for i in "${!FAILED_TARGETS[@]}"; do
        echo "  FAILED: ${FAILED_TARGETS[$i]} (exit=${FAILED_CODES[$i]}) -> ${FAILED_LOGS[$i]}" >&2
    done
    exit 1
fi

echo "=== BUILD DISPATCH COMPLETE (${#SUCCEEDED_TARGETS[@]}/${TOTAL} succeeded) ==="
echo "Logs: ${LOG_DIR}"
