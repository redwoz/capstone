#ifndef CAPSTONE_MELPS7700_DISASSEMBLER_H
#define CAPSTONE_MELPS7700_DISASSEMBLER_H

#include "../../utils.h"

typedef struct melps7700_info {
	unsigned long_m; ///< M flag: 0 = 8-bit accum (default), 1 = 16-bit
	unsigned long_x; ///< X flag: 0 = 16-bit index (default), 1 = already 16-bit (no extra byte)
} melps7700_info;

bool MELPS7700_getInstruction(csh ud, const uint8_t *code, size_t code_len,
			      MCInst *MI, uint16_t *size, uint64_t address,
			      void *inst_info);

void MELPS7700_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id);

const char *MELPS7700_insn_name(csh handle, unsigned int id);
const char *MELPS7700_group_name(csh handle, unsigned int id);
const char *MELPS7700_reg_name(csh handle, unsigned int reg);

#endif