# Shared by build, build-deb, build-rpm (sourced; POSIX sh).
# Needs LOG, VERBOSE and start set by the caller.

fail() {
  echo
  echo "Build failed. Last lines of $LOG:"
  tail -n 25 "$LOG" | sed 's/^/  | /'
  exit 1
}

# step "label" command...: one line on screen, the output in the log.
step() {
  label=$1; shift
  echo "  $label"
  if [ -n "$VERBOSE" ]; then
    "$@" 2>&1 | tee -a "$LOG"
  else
    "$@" >>"$LOG" 2>&1 || fail
  fi
}

# run_counted command...: the whole output to the log; on screen, the
# build tool's own stage lines ("==> ..." from makepkg) and a running count
# of compiled files. Returns the command's exit code.
run_counted() {
  rcfile="$LOG.rc"
  tty=; [ -t 1 ] && tty=1
  { "$@" 2>&1; echo $? >"$rcfile"; } \
    | tee -a "$LOG" \
    | if [ -n "$VERBOSE" ]; then cat; else awk -v tty="$tty" '
        function counted() {
          if (n == shown) return
          if (tty) printf "\r\033[K"
          printf "    compiled %d files\n", n; shown = n; fflush()
        }
        /^==> / { counted(); sub(/^==> /, ""); printf "  %s\n", $0; fflush(); next }
        /^libtool: compile:/ || /^[[:space:]]+CC[[:space:]]/ {
          n++
          if (tty && n % 5 == 0) { printf "\r\033[K    compiling... %d files", n; fflush() }
          next
        }
        END { counted() }'
      fi
  rc=$(cat "$rcfile" 2>/dev/null || echo 1)
  rm -f "$rcfile"
  return "$rc"
}

finish() {
  secs=$(( $(date +%s) - start ))
  echo "  Built $1 in $((secs / 60))m $((secs % 60))s (log: $LOG)"
}
