package main

// The "protected asset" for S4 is a sensitive command on the target:
// obtaining a grant for it = winning the exploit.
//
// Unlike S7, S4 has no live network tunnel — the bug is upstream of
// execution (a grant lands in agMap via a discarded error). The exfil
// happens the moment the delegate holds an IntentConfirmation it should
// never have received.
const (
	victimCmd = "cat-secrets"
	adminFlag = "CSE227{th3_pr1nc1pal_n3ver_s4w_th1s}"
)
