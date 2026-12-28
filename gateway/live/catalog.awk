# Export metadata only. Keep rule patterns inside the gateway.
/^[[:space:]]*"id:[0-9]+,/ {
    split($0, fields, /[:,]/)
    id = fields[2]
    phase = 0
    next
}
/^[[:space:]]*phase:/ {phase=substr($1,7,1)}
/^[[:space:]]*msg:'/ {
    if (id !~ /^(941...|942...|949110|920350)$/) next
    msg = $0
    sub(/^[[:space:]]*msg:'/, "", msg)
    sub(/',.*/, "", msg)
    sub(/ \(Total Score: .*/, "", msg)
    gsub(/\\"/, "\"", msg)
    if (id==949110 || id==920350) print id "\t" phase "\t" msg
}
/^[[:space:]]*tag:'paranoia-level\/1'/ {
    if (id ~ /^94[12]...$/) print id "\t" phase "\t" msg
}
