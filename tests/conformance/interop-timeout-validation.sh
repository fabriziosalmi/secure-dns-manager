#!/usr/bin/env bash

validate_interop_timeout() {
  local value="${RDNS_INTEROP_QUERY_TIMEOUT_SECS:-3}"
  if [[ ! "$value" =~ ^[0-9]{1,2}$ ]]; then
    echo "RDNS_INTEROP_QUERY_TIMEOUT_SECS must be an integer from 3 to 30 seconds" >&2
    return 2
  fi

  local seconds=$((10#$value))
  if (( seconds < 3 || seconds > 30 )); then
    echo "RDNS_INTEROP_QUERY_TIMEOUT_SECS must be an integer from 3 to 30 seconds" >&2
    return 2
  fi

  RDNS_INTEROP_QUERY_TIMEOUT_SECS="$seconds"
  export RDNS_INTEROP_QUERY_TIMEOUT_SECS
}
