#include <stdio.h>

#include <capstone/capstone.h>
#include "cstool.h"

void print_insn_detail_melps7700(csh handle, cs_insn *ins)
{
	int i;
	cs_melps7700 *melps;

	if (ins->detail == NULL) {
		return;
	}

	melps = &(ins->detail->melps7700);
	if (melps->op_count) {
		printf("\top_count: %u\n", melps->op_count);
	}

	for (i = 0; i < melps->op_count; i++) {
		cs_melps7700_op *op = &(melps->operands[i]);
		switch (op->type) {
		default:
			break;
		case MELPS7700_OP_REG:
			printf("\t\toperands[%u].type: REG = %s\n", i,
			       cs_reg_name(handle, op->reg));
			break;
		case MELPS7700_OP_IMM:
			printf("\t\toperands[%u].type: IMM = 0x%x\n", i, op->imm);
			break;
		case MELPS7700_OP_MEM:
			printf("\t\toperands[%u].type: MEM = 0x%x\n", i, op->mem);
			break;
		}
	}
}