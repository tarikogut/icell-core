#!/usr/bin/env bash
# Emit constant labels only. Never echo runtime lines, IDs, config or credentials.
set -euo pipefail
[[ $# == 2 ]] || exit 2
rc=$1; log=$2
[[ $rc =~ ^[0-9]+$ && -f $log ]] || exit 2
work=$(mktemp -d "${TMPDIR:-/tmp}/icell-5gc-gate.XXXXXX"); chmod 700 "$work"; trap 'rm -rf "$work"' EXIT
failed=0
proof(){ if "$@"; then return 0; else return 1; fi; }
mark(){ label=$1; shift; if proof "$@"; then echo "PASS $label"; else echo "FAIL $label"; failed=1; fi; }
# Require exact section sequence and exactly one delimiter for each trusted
# role; no proof may be borrowed from another component or stale transcript.
sections(){ awk -v work="$work" 'BEGIN{n=0;split("amf smf gnb ue upf dn END",keys," ");file="summary"} /^@@ICELL_5GC_/ {n++;expected="@@ICELL_5GC_" keys[n] "@@";if(n>7||$0!=expected){bad=1;exit 1}file=keys[n];next} {if(n>=7){if(length($0)>0) bad=1;next} print >> (work "/" file)} END{if(n!=7||bad)exit 1}' "$log"; }
if ! sections; then echo 'FAIL independent 5GC evidence sections'; exit 1; fi
for section in summary amf smf gnb ue upf dn; do [[ -f $work/$section ]] || { echo 'FAIL independent 5GC evidence section empty'; exit 1; }; done
exact_count(){ local n; n=$(grep -Fc -- "$3" "$2" || true); [[ $n == "$1" ]]; }
exact_line(){ local n; n=$(grep -Fxc -- "$2" "$1" || true); [[ $n == 1 ]]; }
mark 'runner exit 0' test "$rc" = 0
mark 'isolated start' exact_line "$work/summary" 'ICELL_5GC_ISOLATED_START=1'
mark 'sixteen distinct authorized TUNs' exact_line "$work/summary" 'ICELL_5GC_DISTINCT_TUNS=16'
for idx in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    mark "UE$idx source-qualified data" exact_line "$work/summary" "ICELL_5GC_TUN_DATA_OK=$idx"
done
mark 'sixteen actual successful ping results' exact_count 16 "$work/summary" '1 packets transmitted, 1 received, 0% packet loss'
mark 'documentation route removed no default' exact_line "$work/summary" 'ICELL_5GC_ROUTE_CLEAN=1'
mark 'AMF and pings exit 0' exact_line "$work/summary" 'Sixteen pings exit: 0, multi-AMF exit: 0'
mark 'SMF UPF DN live at settlement' exact_line "$work/summary" 'ICELL_5GC_ROLES_ALIVE=1'
mark 'independent N2 NG setup' exact_count 1 "$work/gnb" 'NG Setup procedure is successful'
amf_stage(){ awk 'BEGIN{split("AuthenticationRequested SecurityModeRequested InitialContextRequested ContextEstablished Registered SessionSetupRequested SessionActive",stage," ") } /^AMF status / { if($3=="Setup"){setup++;next} if($4!="UE"||$5!~/^Some\(([1-9]|1[0-6])\);$/){bad=1;next} id=substr($5,6,length($5)-7);k=++step[id];if(k>7||$3!=stage[k])bad=1; if($3=="SessionActive"&&$7==16&&$9==16) concurrent++ } END{for(i=1;i<=16;i++)if(step[i]!=7)bad=1;if(bad||setup!=1||concurrent!=1)exit 1}' "$work/amf"; }
mark 'sixteen distinct UE owners N2 protected registration and PDU activation stages' amf_stage
mark 'sixteen independently committed owner/lease/PAA/TEID identities' exact_line "$work/amf" 'ICELL_5GC_SIXTEEN_CONFIRMED_OWNERS=16'
mark 'sixteen AMF contexts simultaneously active' exact_count 1 "$work/amf" 'All 16 distinct UE sessions concurrently active'
mark 'AMF explicit PFCP deletion and association release' exact_count 1 "$work/amf" 'All 16 PFCP sessions deleted; association released'
mark 'independent UERANSIM sixteen PDU accepts' exact_count 16 "$work/ue" 'PDU Session establishment is successful PSI[1]'
mark 'independent SMF sixteen preparations' exact_count 16 "$work/smf" 'SMF response "prepared"; sessions pending/active '
smf_final(){ awk '/^SMF response /{if($0!~/^SMF response "(prepared|accepted)"; sessions pending\/active ([0-9]|1[0-6])$/)bad=1; n=$NF+0; if(n==16&&!peak){peak=1;last_n=16} if(peak){if(n>last_n||n<last_n-1)bad=1;last_n=n}last=$0} END{if(bad||!peak||last_n!=0||last!~/^SMF response "accepted"; sessions pending\/active 0$/)exit 1}' "$work/smf"; }
mark 'SMF 16 through each intermediate count to 0 session settlement' smf_final
upf_final(){ awk -F '[:, ]+' '/^UPF counters: N4 accepted /{if(NF!=21||$5!~/^[0-9]+$/||$8!~/^[0-9]+$/||$12!~/^[0-9]+$/||$15!~/^[0-9]+$/||$18!~/^[0-9]+$/||$21!~/^[0-9]+$/){bad=1;next} a=$5+0;r=$8+0;s=$12+0;u=$15+0;d=$18+0;rej=$21+0;if(r||rej||s>16||u>16||d>16||a<prev_a||u<prev_u||d<prev_d)bad=1;if(s==16&&!peak){peak=1;last_count=16}if(peak){if(s>last_count||s<last_count-1)bad=1;last_count=s}prev_a=a;prev_u=u;prev_d=d;last_s=s;last_a=a;last_u=u;last_d=d;n++} END{if(bad||!n||!peak||last_count!=0||last_s!=0||last_a<64||last_u!=16||last_d!=16)exit 1}' "$work/upf"; }
mark 'N4 PFCP 16 through each intermediate count to 0 and N3 up/down 16 with no rejects' upf_final
mark 'independent DN sixteen authorized data replies' exact_count 16 "$work/dn" 'Verified authorized external local data-network ICMP echo reply'
if [[ $failed == 0 ]]; then echo 'PASS independent 5GC sixteen-UE separate AMF SMF UPF software gate'; else echo 'BLOCKED/FAIL independent 5GC sixteen-UE software gate'; fi
exit "$failed"
