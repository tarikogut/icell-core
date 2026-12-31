#!/usr/bin/env bash
# Only constant marker labels pass into public artifacts. Never print log lines.
set -euo pipefail
test "$#" = 3 || { echo "usage: gate-evidence.sh {5g|lte} <runner-exit> <private-log>"; exit 2; }
kind=$1; rc=$2; log=$3
case "$rc" in ''|*[!0-9]*) exit 2;; esac
test -f "$log" || { echo "FAIL runner evidence unavailable"; exit 1; }
failed=0
mark(){
  if grep -Fq -- "$2" "$log"; then printf 'PASS %s\n' "$1"; else printf 'FAIL %s\n' "$1"; failed=1; fi
}
if [ "$rc" = 0 ]; then echo "PASS simulator runner exit 0"; else echo "FAIL simulator runner nonzero exit"; failed=1; fi
case "$kind" in
5g)
  mark ngap-setup 'NG Setup procedure is successful'
  mark protected-registration 'Verified protected Registration Complete received'
  mark ran-context 'AMF procedure: ContextEstablished'
  mark pdu-session 'PDU Session establishment is successful PSI[1]'
  mark n4-establish 'N4 PFCP Session Establishment accepted'
  mark n4-modify 'N4 PFCP Session Modification accepted'
  mark n3-gateway-echo 'Verified session-bound N3 ICMP echo reply sent'
  mark n4-delete 'N4 PFCP Session Deletion accepted'
  mark independent-tun-ping 'Ping exit: 0, AMF exit: 0'
  ;;
lte)
  mark s1ap-setup 'MME procedure: SetupComplete'
  mark eps-security 'MME procedure: SecurityModeCommand'
  mark eps-attach-complete 'Verified protected LTE Attach Complete, E-RAB response and accepted S11 Modify Bearer'
  mark independent-ue-attached 'Network attach successful.'
  mark independent-ue-ping '2 packets transmitted, 2 received, 0% packet loss'
  mark independent-s11-s8-release 'Verified S11/S8 Delete Session; ICMP replies forwarded:'
  mark full-lte-final 'Independent LTE Attach Complete and GTP-U data proved'
  ;;
*) exit 2;;
esac
if [ "$failed" = 0 ]; then echo "PASS independent $kind conformance subset"; else echo "BLOCKED/FAIL independent $kind conformance subset"; fi
exit "$failed"
