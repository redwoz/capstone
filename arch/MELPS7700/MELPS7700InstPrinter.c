#include "capstone/melps7700.h"
#include "MELPS7700Disassembler.h"
#include "MELPS7700InstPrinter.h"

static uint32_t op0(MCInst *MI)
{
	return (uint32_t)MI->Operands[0].ImmVal;
}

static uint32_t op1(MCInst *MI)
{
	return (uint32_t)MI->Operands[1].ImmVal;
}

static uint32_t op2(MCInst *MI)
{
	return (uint32_t)MI->Operands[2].ImmVal;
}

void MELPS7700_printInst(MCInst *MI, struct SStream *O, void *PrinterInfo)
{
#ifndef CAPSTONE_DIET
	cs_detail *detail = MI->flat_insn->detail;
	uint16_t insn_size = (MI->flat_insn && MI->flat_insn->size) ? MI->flat_insn->size : MI->size;
	melps7700_addr_mode am = (melps7700_addr_mode)(MI->Opcode & 0xff);
	unsigned insn_id = (MI->Opcode >> 8) & 0xffff;
	const char *mnemonic = MELPS7700_insn_name((csh)MI->csh, insn_id);

	if (!mnemonic) {
		mnemonic = "invalid";
	}
	SStream_concat0(O, mnemonic);

	if (detail) {
		am = detail->melps7700.am;
	}

	/* Handle instructions with non-standard operand formats */
	switch ((melps7700_insn)insn_id) {
	case MELPS7700_INS_LDM:
		/* LDM #imm, addr — immediate (op1, M-dependent width), address (op0) */
		if (am == MELPS7700_AM_DIR || am == MELPS7700_AM_DIR_X) {
			SStream_concat(O, " #0x%x, 0x%02x", op1(MI), op0(MI) & 0xff);
		} else if (am == MELPS7700_AM_ABS || am == MELPS7700_AM_ABS_X) {
			SStream_concat(O, " #0x%x, 0x%04x", op1(MI), op0(MI) & 0xffff);
		}
		return;
	case MELPS7700_INS_MVP:
	case MELPS7700_INS_MVN:
		SStream_concat(O, " 0x%02x, 0x%02x", op0(MI) & 0xff, op1(MI) & 0xff);
		return;
	case MELPS7700_INS_PSH:
	case MELPS7700_INS_PUL:
		SStream_concat(O, " #0x%02x", op0(MI) & 0xff);
		return;
	case MELPS7700_INS_PER:
		SStream_concat(O, " 0x%04x",
			(uint32_t)((MI->address + insn_size + (int16_t)op0(MI)) & 0xffff));
		return;
	default:
		break;
	}

	switch (am) {
	case MELPS7700_AM_NONE:
		break;
	case MELPS7700_AM_A:
		SStream_concat0(O, " a");
		break;
	case MELPS7700_AM_B:
		SStream_concat0(O, " b");
		break;
	case MELPS7700_AM_IMM:
		SStream_concat(O, " #0x%x", op0(MI));
		break;
	case MELPS7700_AM_DIR:
	case MELPS7700_AM_DIR_IND:
	case MELPS7700_AM_DIR_IND_X:
	case MELPS7700_AM_DIR_IND_Y:
	case MELPS7700_AM_DIR_X:
	case MELPS7700_AM_DIR_Y:
	case MELPS7700_AM_SR:
	case MELPS7700_AM_SR_IND_Y:
	case MELPS7700_AM_DIR_L_IND:
	case MELPS7700_AM_DIR_L_IND_Y:
		SStream_concat(O, " 0x%02x", op0(MI));
		break;
	case MELPS7700_AM_REL: {
		/* PC carry/borrow adjusts PG (software manual 2.1.6). */
		int32_t displacement = insn_size == 3 ? (int16_t)op0(MI) : (int8_t)op0(MI);
		SStream_concat(O, " 0x%04x", (uint32_t)((MI->address + insn_size + displacement) & 0xffffff));
		break;
	}
	case MELPS7700_AM_ABS:
	case MELPS7700_AM_ABS_X:
	case MELPS7700_AM_ABS_Y:
	case MELPS7700_AM_ABS_IND:
	case MELPS7700_AM_ABS_X_IND:
	case MELPS7700_AM_L_ABS:
		SStream_concat(O, " 0x%04x", op0(MI));
		break;
	case MELPS7700_AM_ABL:
	case MELPS7700_AM_ABL_X:
		SStream_concat(O, " 0x%06x", op0(MI));
		break;
	case MELPS7700_AM_BIT_DIR:
		SStream_concat(O, " 0x%02x, #0x%x", op0(MI) & 0xff, op1(MI));
		break;
	case MELPS7700_AM_BIT_ABS:
		SStream_concat(O, " 0x%04x, #0x%x", op0(MI) & 0xffff, op1(MI));
		break;
	case MELPS7700_AM_BIT_REL_DIR:
		SStream_concat(O, " 0x%02x, #0x%x, 0x%04x", op0(MI) & 0xff, op1(MI),
			      (uint32_t)((MI->address + insn_size + (int8_t)(op2(MI) & 0xff)) & 0xffffff));
		break;
	case MELPS7700_AM_BIT_REL_ABS:
		SStream_concat(O, " 0x%04x, #0x%x, 0x%04x", op0(MI) & 0xffff, op1(MI),
			      (uint32_t)((MI->address + insn_size + (int8_t)(op2(MI) & 0xff)) & 0xffffff));
		break;
	default:
		break;
	}
#endif
}