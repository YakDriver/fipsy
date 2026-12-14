#include "textflag.h"

TEXT ·Asm(SB), NOSPLIT, $0-0
	CALL ·fromAsm(SB)
	RET
