# Compile only validated field names, actions and literal words. No raw directives.
NR==1 {
    if (NF!=3 || length($1)!=16 || $1 !~ /^[a-f0-9]+$/ || $2 !~ /^(On|DetectionOnly)$/ || $3 !~ /^([1-9]|1[0-9]|20)$/) exit 1
    next
}
{
    if (NR>21 || NF!=4 || $1 !~ /^[0-9]+$/ || length($1)!=7 || $1<1100000 || $1>1199999 || seen[$1]++) exit 1
    if ($2 !~ /^(q|title|body)$/ || $3 !~ /^(deny|log)$/ || length($4)>40 || $4 !~ /^[a-z0-9_-]+$/) exit 1
    act=($3=="deny" ? "deny,status:403" : "pass")
    # A hyphen is not a word character. Require a non-word neighbour
    # at that edge instead of reversing the meaning of a boundary.
    left = (substr($4,1,1)=="-" ? "(?<!\\w)" : "\\b")
    right = (substr($4,length($4),1)=="-" ? "(?!\\w)" : "\\b")
    printf "SecRule ARGS:%s \"@rx %s%s%s\" \"id:%s,phase:2,t:none,t:lowercase,%s,log,auditlog,msg:'Local %s rule on %s'\"\n", $2,left,$4,right,$1,act,$3,$2
}
END {if (!NR) exit 1}
