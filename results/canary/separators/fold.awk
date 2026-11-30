# fold.awk: keep go test -v's result lines and messages, name a parallel subtest only before its first message, and
# fold each run of messages that differ only in a byte count into one line with the range and how many it stands for
function flush() { if (prev != "") { k = prev; sub(/#/, lo ".." hi, k); print k " (" n " lines)" }; prev = "" }
/^=== (RUN|PAUSE)/ || /^20[0-9][0-9]\// { next }
/^=== (CONT|NAME)/ { flush(); name = $0; next }
/^ *--- / { flush(); name = ""; print; next }
{
  if (name != "") { flush(); print name; name = "" }
  line = $0
  if (match(line, /[0-9]+ bytes from/) || match(line, /a [0-9]+-byte description/)) {
    num = substr(line, RSTART, RLENGTH); gsub(/[^0-9]/, "", num)
    key = line; sub(/[0-9]+ bytes from/, "# bytes from", key); sub(/a [0-9]+-byte description/, "a #-byte description", key)
    if (key == prev && num == hi + 1) { hi = num; n++; next }
    flush(); prev = key; lo = hi = num; n = 1; next
  }
  flush(); print line
}
END { flush() }
