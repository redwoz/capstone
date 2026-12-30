#include <string.h>

#include "capstone/melps7700.h"
#include "MELPS7700Disassembler.h"

#define MELPS7700_FLAG_EXT_7750 1

typedef struct melps7700_decoded_entry {
	melps7700_insn insn;
	melps7700_addr_mode am;
	uint8_t flags;
} melps7700_decoded_entry;

static const char *const RegNames[] = { "invalid", "a", "b", "x", "y", "s", "p" };
static const char *const GroupNames[] = { NULL, "jump", "call", "ret", "int", "iret", "branch_relative" };

static const char *const InsnNames[MELPS7700_INS_ENDING] = {
	"invalid",
	"adc", "and", "asl", "bbc", "bbs", "bcc", "bcs", "beq", "bmi", "bne", "bpl", "bra", "brk", "bvc", "bvs", "clb",
	"clc", "cli", "clm", "clp", "clv", "cmp", "cpx", "cpy", "dec", "dex", "dey", "div", "divs", "eor", "exts", "extz",
	"inc", "inx", "iny", "jmp", "jsr", "lda", "ldm", "ldt", "ldx", "ldy", "lsr", "mpy", "mpys", "mvn", "mvp", "nop",
	"ora", "pea", "pei", "per", "pha", "phb", "phd", "phg", "php", "pht", "phx", "phy", "pla", "plb", "pld", "plp", "plt",
	"plx", "ply", "psh", "pul", "rla", "rol", "ror", "rti", "rtl", "rts", "sbc", "seb", "sec", "sei", "sem", "sep", "sta",
	"stp", "stx", "sty", "tad", "tas", "tax", "tay", "tbd", "tbs", "tbx", "tby", "tda", "tdb", "tsa", "tsb", "tsx", "txa",
	"txb", "txs", "txy", "tya", "tyb", "tyx", "wit", "xab"
};

#include "MELPS7700InsnTable.inc"

typedef struct mnemonic_map {
	const char *name;
	melps7700_insn insn;
} mnemonic_map;

static const mnemonic_map MnemonicMap[] = {
	{ "ADC", MELPS7700_INS_ADC }, { "AND", MELPS7700_INS_AND }, { "ASL", MELPS7700_INS_ASL }, { "BBC", MELPS7700_INS_BBC },
	{ "BBS", MELPS7700_INS_BBS }, { "BCC", MELPS7700_INS_BCC }, { "BCS", MELPS7700_INS_BCS }, { "BEQ", MELPS7700_INS_BEQ },
	{ "BMI", MELPS7700_INS_BMI }, { "BNE", MELPS7700_INS_BNE }, { "BPL", MELPS7700_INS_BPL }, { "BRA", MELPS7700_INS_BRA },
	{ "BRK", MELPS7700_INS_BRK }, { "BVC", MELPS7700_INS_BVC }, { "BVS", MELPS7700_INS_BVS }, { "CLB", MELPS7700_INS_CLB },
	{ "CLC", MELPS7700_INS_CLC }, { "CLI", MELPS7700_INS_CLI }, { "CLM", MELPS7700_INS_CLM }, { "CLP", MELPS7700_INS_CLP },
	{ "CLV", MELPS7700_INS_CLV }, { "CMP", MELPS7700_INS_CMP }, { "CPX", MELPS7700_INS_CPX }, { "CPY", MELPS7700_INS_CPY },
	{ "DEC", MELPS7700_INS_DEC }, { "DEX", MELPS7700_INS_DEX }, { "DEY", MELPS7700_INS_DEY }, { "DIV", MELPS7700_INS_DIV },
	{ "DIVS", MELPS7700_INS_DIVS }, { "EOR", MELPS7700_INS_EOR }, { "EXTS", MELPS7700_INS_EXTS }, { "EXTZ", MELPS7700_INS_EXTZ },
	{ "INC", MELPS7700_INS_INC }, { "INX", MELPS7700_INS_INX }, { "INY", MELPS7700_INS_INY }, { "JMP", MELPS7700_INS_JMP },
	{ "JSR", MELPS7700_INS_JSR }, { "LDA", MELPS7700_INS_LDA }, { "LDM", MELPS7700_INS_LDM }, { "LDT", MELPS7700_INS_LDT },
	{ "LDX", MELPS7700_INS_LDX }, { "LDY", MELPS7700_INS_LDY }, { "LSR", MELPS7700_INS_LSR }, { "MPY", MELPS7700_INS_MPY },
	{ "MPYS", MELPS7700_INS_MPYS }, { "MVN", MELPS7700_INS_MVN }, { "MVP", MELPS7700_INS_MVP }, { "NOP", MELPS7700_INS_NOP },
	{ "ORA", MELPS7700_INS_ORA }, { "PEA", MELPS7700_INS_PEA }, { "PEI", MELPS7700_INS_PEI }, { "PER", MELPS7700_INS_PER },
	{ "PHA", MELPS7700_INS_PHA }, { "PHB", MELPS7700_INS_PHB }, { "PHD", MELPS7700_INS_PHD }, { "PHG", MELPS7700_INS_PHG },
	{ "PHP", MELPS7700_INS_PHP }, { "PHT", MELPS7700_INS_PHT }, { "PHX", MELPS7700_INS_PHX }, { "PHY", MELPS7700_INS_PHY },
	{ "PLA", MELPS7700_INS_PLA }, { "PLB", MELPS7700_INS_PLB }, { "PLD", MELPS7700_INS_PLD }, { "PLP", MELPS7700_INS_PLP },
	{ "PLT", MELPS7700_INS_PLT }, { "PLX", MELPS7700_INS_PLX }, { "PLY", MELPS7700_INS_PLY }, { "PSH", MELPS7700_INS_PSH },
	{ "PUL", MELPS7700_INS_PUL }, { "RLA", MELPS7700_INS_RLA }, { "ROL", MELPS7700_INS_ROL }, { "ROR", MELPS7700_INS_ROR },
	{ "RTI", MELPS7700_INS_RTI }, { "RTL", MELPS7700_INS_RTL }, { "RTS", MELPS7700_INS_RTS }, { "SBC", MELPS7700_INS_SBC },
	{ "SEB", MELPS7700_INS_SEB }, { "SEC", MELPS7700_INS_SEC }, { "SEI", MELPS7700_INS_SEI }, { "SEM", MELPS7700_INS_SEM },
	{ "SEP", MELPS7700_INS_SEP }, { "STA", MELPS7700_INS_STA }, { "STP", MELPS7700_INS_STP }, { "STX", MELPS7700_INS_STX },
	{ "STY", MELPS7700_INS_STY }, { "TAD", MELPS7700_INS_TAD }, { "TAS", MELPS7700_INS_TAS }, { "TAX", MELPS7700_INS_TAX },
	{ "TAY", MELPS7700_INS_TAY }, { "TBD", MELPS7700_INS_TBD }, { "TBS", MELPS7700_INS_TBS }, { "TBX", MELPS7700_INS_TBX },
	{ "TBY", MELPS7700_INS_TBY }, { "TDA", MELPS7700_INS_TDA }, { "TDB", MELPS7700_INS_TDB }, { "TSA", MELPS7700_INS_TSA },
	{ "TSB", MELPS7700_INS_TSB }, { "TSX", MELPS7700_INS_TSX }, { "TXA", MELPS7700_INS_TXA }, { "TXB", MELPS7700_INS_TXB },
	{ "TXS", MELPS7700_INS_TXS }, { "TXY", MELPS7700_INS_TXY }, { "TYA", MELPS7700_INS_TYA }, { "TYB", MELPS7700_INS_TYB },
	{ "TYX", MELPS7700_INS_TYX }, { "WIT", MELPS7700_INS_WIT }, { "XAB", MELPS7700_INS_XAB }
};

typedef struct am_map {
	const char *ops;
	melps7700_addr_mode am;
} am_map;

static const am_map AddressModeMap[] = {
	{ "A", MELPS7700_AM_A }, { "B", MELPS7700_AM_B },
	{ "A,(DIR,X)", MELPS7700_AM_DIR_IND_X }, { "B,(DIR,X)", MELPS7700_AM_DIR_IND_X }, { "(DIR,X)", MELPS7700_AM_DIR_IND_X },
	{ "A,(DIR)", MELPS7700_AM_DIR_IND }, { "B,(DIR)", MELPS7700_AM_DIR_IND }, { "(DIR)", MELPS7700_AM_DIR_IND },
	{ "A,(DIR),Y", MELPS7700_AM_DIR_IND_Y }, { "B,(DIR),Y", MELPS7700_AM_DIR_IND_Y }, { "(DIR),Y", MELPS7700_AM_DIR_IND_Y },
	{ "A,SR", MELPS7700_AM_SR }, { "B,SR", MELPS7700_AM_SR }, { "SR", MELPS7700_AM_SR },
	{ "A,(SR),Y", MELPS7700_AM_SR_IND_Y }, { "B,(SR),Y", MELPS7700_AM_SR_IND_Y }, { "(SR),Y", MELPS7700_AM_SR_IND_Y },
	{ "A,DIR", MELPS7700_AM_DIR }, { "B,DIR", MELPS7700_AM_DIR }, { "DIR", MELPS7700_AM_DIR },
	{ "A,DIR,X", MELPS7700_AM_DIR_X }, { "B,DIR,X", MELPS7700_AM_DIR_X }, { "DIR,X", MELPS7700_AM_DIR_X },
	{ "DIR,Y", MELPS7700_AM_DIR_Y },
	{ "A,L(DIR)", MELPS7700_AM_DIR_L_IND }, { "B,L(DIR)", MELPS7700_AM_DIR_L_IND }, { "L(DIR)", MELPS7700_AM_DIR_L_IND },
	{ "A,L(DIR),Y", MELPS7700_AM_DIR_L_IND_Y }, { "B,L(DIR),Y", MELPS7700_AM_DIR_L_IND_Y }, { "L(DIR),Y", MELPS7700_AM_DIR_L_IND_Y },
	{ "A,IMM", MELPS7700_AM_IMM }, { "B,IMM", MELPS7700_AM_IMM }, { "IMM", MELPS7700_AM_IMM },
	{ "A,ABS", MELPS7700_AM_ABS }, { "B,ABS", MELPS7700_AM_ABS }, { "ABS", MELPS7700_AM_ABS },
	{ "A,ABS,X", MELPS7700_AM_ABS_X }, { "B,ABS,X", MELPS7700_AM_ABS_X }, { "ABS,X", MELPS7700_AM_ABS_X },
	{ "A,ABS,Y", MELPS7700_AM_ABS_Y }, { "B,ABS,Y", MELPS7700_AM_ABS_Y }, { "ABS,Y", MELPS7700_AM_ABS_Y },
	{ "A,ABL", MELPS7700_AM_ABL }, { "B,ABL", MELPS7700_AM_ABL }, { "ABL", MELPS7700_AM_ABL },
	{ "A,ABL,X", MELPS7700_AM_ABL_X }, { "B,ABL,X", MELPS7700_AM_ABL_X }, { "ABL,X", MELPS7700_AM_ABL_X },
	{ "REL", MELPS7700_AM_REL },
	{ "DIR,b", MELPS7700_AM_BIT_DIR }, { "ABS,b", MELPS7700_AM_BIT_ABS },
	{ "DIR,b,R", MELPS7700_AM_BIT_REL_DIR }, { "ABS,b,R", MELPS7700_AM_BIT_REL_ABS },
	{ "(ABS)", MELPS7700_AM_ABS_IND }, { "(ABS,X)", MELPS7700_AM_ABS_X_IND },
	{ "L(ABS)", MELPS7700_AM_L_ABS }
};

static const char *get_table_cell(const char *const rows[16], uint8_t opcode)
{
	static char cell[64];
	const char *row = rows[(opcode >> 4) & 0x0f];
	uint8_t col = opcode & 0x0f;
	uint8_t i;
	uint8_t start = 0;
	uint8_t end = 0;
	uint8_t cur = 0;

	for (i = 0; row[i] != '\0'; i++) {
		if (row[i] == ';') {
			if (cur == col) {
				end = i;
				break;
			}
			cur++;
			start = i + 1;
		}
	}

	if (row[i] == '\0') {
		if (cur == col) {
			end = i;
		} else {
			return NULL;
		}
	}

	if (end <= start) {
		return NULL;
	}

	if ((end - start) >= sizeof(cell)) {
		return NULL;
	}

	memcpy(cell, row + start, end - start);
	cell[end - start] = '\0';
	return cell;
}

static melps7700_insn lookup_insn(const char *mnemonic)
{
	size_t i;
	for (i = 0; i < ARR_SIZE(MnemonicMap); i++) {
		if (!strcmp(MnemonicMap[i].name, mnemonic)) {
			return MnemonicMap[i].insn;
		}
	}
	return MELPS7700_INS_INVALID;
}

static melps7700_addr_mode lookup_mode(const char *ops)
{
	size_t i;
	if (!ops || !ops[0]) {
		return MELPS7700_AM_NONE;
	}
	for (i = 0; i < ARR_SIZE(AddressModeMap); i++) {
		if (!strcmp(AddressModeMap[i].ops, ops)) {
			return AddressModeMap[i].am;
		}
	}
	return MELPS7700_AM_NONE;
}

/* Return the number of immediate operand bytes for an instruction.
 *
 * MELPS7700 has two processor-status flags that change immediate widths:
 *   M flag: 0 → 16-bit accumulator (2 bytes), 1 → 8-bit (1 byte)
 *   X flag: 0 → 16-bit index regs  (2 bytes), 1 → 8-bit (1 byte)
 *
 * The info->long_m / info->long_x fields track the current state:
 *   long_m=1 means M=0 → 16-bit accumulator → 2 bytes
 *   long_x=1 means X=0 → 16-bit index regs  → already the default 2 bytes
 *
 * Defaults match hardware reset state: M=1 (8-bit accum), X=0 (16-bit index).
 */
static uint8_t imm_operand_bytes(melps7700_insn insn, const melps7700_info *info)
{
	switch (insn) {
	/* Index-register operations — depends on X flag. */
	case MELPS7700_INS_CPX:
	case MELPS7700_INS_CPY:
	case MELPS7700_INS_LDX:
	case MELPS7700_INS_LDY:
		/* long_x=0 (default, X=0) → 16-bit → 2 bytes
		 * long_x=1 (X=1, set by SEX/SEP) → 8-bit → 1 byte */
		return info->long_x ? 1 : 2;

	/* Accumulator operations — depends on M flag. */
	case MELPS7700_INS_ADC:
	case MELPS7700_INS_AND:
	case MELPS7700_INS_CMP:
	case MELPS7700_INS_EOR:
	case MELPS7700_INS_LDA:
	case MELPS7700_INS_ORA:
	case MELPS7700_INS_SBC:
	/* Multiply/divide/rotate — also depends on M flag. */
	case MELPS7700_INS_MPY:
	case MELPS7700_INS_DIV:
	case MELPS7700_INS_MPYS:
	case MELPS7700_INS_DIVS:
	case MELPS7700_INS_RLA:
		/* long_m=0 (default, M=1) → 8-bit → 1 byte
		 * long_m=1 (M=0, set by CLM/CLP) → 16-bit → 2 bytes */
		return info->long_m ? 2 : 1;

	/* Always 8-bit immediates: SEP, CLP, LDT, etc. */
	default:
		return 1;
	}
}

static uint8_t mode_operand_bytes(melps7700_addr_mode am, melps7700_insn insn,
				  const melps7700_info *info)
{
	switch (am) {
	default:
	case MELPS7700_AM_NONE:
	case MELPS7700_AM_A:
	case MELPS7700_AM_B:
		return 0;
	case MELPS7700_AM_DIR_IND_X:
	case MELPS7700_AM_DIR_IND:
	case MELPS7700_AM_DIR_IND_Y:
	case MELPS7700_AM_SR:
	case MELPS7700_AM_SR_IND_Y:
	case MELPS7700_AM_DIR:
	case MELPS7700_AM_DIR_X:
	case MELPS7700_AM_DIR_Y:
	case MELPS7700_AM_DIR_L_IND:
	case MELPS7700_AM_DIR_L_IND_Y:
	case MELPS7700_AM_REL:
		return 1;
	case MELPS7700_AM_IMM:
		return imm_operand_bytes(insn, info);
	case MELPS7700_AM_ABS:
	case MELPS7700_AM_ABS_X:
	case MELPS7700_AM_ABS_Y:
	case MELPS7700_AM_ABS_IND:
	case MELPS7700_AM_ABS_X_IND:
	case MELPS7700_AM_L_ABS:
		return 2;
	/* BIT modes: mask operand is 1 byte (m=1) or 2 bytes (m=0). */
	case MELPS7700_AM_BIT_DIR:
		return 1 + (info->long_m ? 2 : 1);       /* dir + mask */
	case MELPS7700_AM_ABL:
	case MELPS7700_AM_ABL_X:
		return 3;
	case MELPS7700_AM_BIT_ABS:
		return 2 + (info->long_m ? 2 : 1);       /* abs + mask */
	case MELPS7700_AM_BIT_REL_DIR:
		return 1 + (info->long_m ? 2 : 1) + 1;  /* dir + mask + rel */
	case MELPS7700_AM_BIT_REL_ABS:
		return 2 + (info->long_m ? 2 : 1) + 1;  /* abs + mask + rel */
	}
}

static uint32_t read_u24(const uint8_t *data)
{
	return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16);
}

static void set_operand(cs_melps7700 *op, uint8_t idx, melps7700_op_type type, uint32_t value)
{
	op->operands[idx].type = type;
	if (type == MELPS7700_OP_REG) {
		op->operands[idx].reg = (melps7700_reg)value;
	} else if (type == MELPS7700_OP_IMM) {
		op->operands[idx].imm = value;
	} else if (type == MELPS7700_OP_MEM) {
		op->operands[idx].mem = value;
	}
}

static void fill_detail(const uint8_t *data, melps7700_addr_mode am,
			melps7700_insn insn, MCInst *MI,
			const melps7700_info *info)
{
	cs_detail *detail = MI->flat_insn->detail;
	cs_melps7700 *op = &detail->melps7700;
	memset(op, 0, sizeof(*op));
	op->am = am;

	/* Handle instructions with non-standard operand layouts */
	if (insn == MELPS7700_INS_LDM) {
		uint8_t addr_bytes = (am == MELPS7700_AM_ABS || am == MELPS7700_AM_ABS_X) ? 2 : 1;
		uint8_t imm_bytes = info->long_m ? 2 : 1;
		uint32_t addr_val = (addr_bytes == 2) ?
			((uint32_t)data[0] | ((uint32_t)data[1] << 8)) : data[0];
		uint32_t imm_val = (imm_bytes == 2) ?
			((uint32_t)data[addr_bytes] | ((uint32_t)data[addr_bytes + 1] << 8)) :
			data[addr_bytes];
		set_operand(op, 0, MELPS7700_OP_IMM, imm_val);
		set_operand(op, 1, MELPS7700_OP_MEM, addr_val);
		op->op_count = 2;
		return;
	}
	if (insn == MELPS7700_INS_MVP || insn == MELPS7700_INS_MVN) {
		set_operand(op, 0, MELPS7700_OP_IMM, data[0]);
		set_operand(op, 1, MELPS7700_OP_IMM, data[1]);
		op->op_count = 2;
		return;
	}
	if (insn == MELPS7700_INS_PSH || insn == MELPS7700_INS_PUL) {
		set_operand(op, 0, MELPS7700_OP_IMM, data[0]);
		op->op_count = 1;
		return;
	}
	if (insn == MELPS7700_INS_PER) {
		set_operand(op, 0, MELPS7700_OP_IMM, (uint32_t)data[0] | ((uint32_t)data[1] << 8));
		op->op_count = 1;
		return;
	}

	switch (am) {
	case MELPS7700_AM_A:
		set_operand(op, 0, MELPS7700_OP_REG, MELPS7700_REG_A);
		op->op_count = 1;
		break;
	case MELPS7700_AM_B:
		set_operand(op, 0, MELPS7700_OP_REG, MELPS7700_REG_B);
		op->op_count = 1;
		break;
	case MELPS7700_AM_IMM: {
		uint8_t imm_bytes = imm_operand_bytes(insn, info);
		if (imm_bytes == 2)
			set_operand(op, 0, MELPS7700_OP_IMM, (uint32_t)data[0] | ((uint32_t)data[1] << 8));
		else
			set_operand(op, 0, MELPS7700_OP_IMM, data[0]);
		op->op_count = 1;
		break;
	}
	case MELPS7700_AM_DIR:
	case MELPS7700_AM_DIR_X:
	case MELPS7700_AM_DIR_Y:
	case MELPS7700_AM_DIR_IND:
	case MELPS7700_AM_DIR_IND_X:
	case MELPS7700_AM_DIR_IND_Y:
	case MELPS7700_AM_DIR_L_IND:
	case MELPS7700_AM_DIR_L_IND_Y:
	case MELPS7700_AM_SR:
	case MELPS7700_AM_SR_IND_Y:
		set_operand(op, 0, MELPS7700_OP_MEM, data[0]);
		op->op_count = 1;
		break;
	case MELPS7700_AM_REL:
		set_operand(op, 0, MELPS7700_OP_MEM, (uint32_t)MI->Operands[0].ImmVal);
		op->op_count = 1;
		break;
	case MELPS7700_AM_ABS:
	case MELPS7700_AM_ABS_X:
	case MELPS7700_AM_ABS_Y:
	case MELPS7700_AM_ABS_IND:
	case MELPS7700_AM_ABS_X_IND:
	case MELPS7700_AM_L_ABS:
		set_operand(op, 0, MELPS7700_OP_MEM, (uint32_t)data[0] | ((uint32_t)data[1] << 8));
		op->op_count = 1;
		break;
	case MELPS7700_AM_ABL:
	case MELPS7700_AM_ABL_X:
		set_operand(op, 0, MELPS7700_OP_MEM, read_u24(data));
		op->op_count = 1;
		break;
	case MELPS7700_AM_BIT_DIR: {
		uint8_t mb = info->long_m ? 2 : 1;
		set_operand(op, 0, MELPS7700_OP_MEM, data[0]);
		set_operand(op, 1, MELPS7700_OP_IMM,
			    mb == 2 ? ((uint32_t)data[1] | ((uint32_t)data[2] << 8)) : data[1]);
		op->op_count = 2;
		break;
	}
	case MELPS7700_AM_BIT_ABS: {
		uint8_t mb = info->long_m ? 2 : 1;
		set_operand(op, 0, MELPS7700_OP_MEM, (uint32_t)data[0] | ((uint32_t)data[1] << 8));
		set_operand(op, 1, MELPS7700_OP_IMM,
			    mb == 2 ? ((uint32_t)data[2] | ((uint32_t)data[3] << 8)) : data[2]);
		op->op_count = 2;
		break;
	}
	case MELPS7700_AM_BIT_REL_DIR: {
		uint8_t mb = info->long_m ? 2 : 1;
		set_operand(op, 0, MELPS7700_OP_MEM, data[0]);
		set_operand(op, 1, MELPS7700_OP_IMM,
			    mb == 2 ? ((uint32_t)data[1] | ((uint32_t)data[2] << 8)) : data[1]);
		set_operand(op, 2, MELPS7700_OP_MEM, data[1 + mb]);
		op->op_count = 3;
		break;
	}
	case MELPS7700_AM_BIT_REL_ABS: {
		uint8_t mb = info->long_m ? 2 : 1;
		set_operand(op, 0, MELPS7700_OP_MEM, (uint32_t)data[0] | ((uint32_t)data[1] << 8));
		set_operand(op, 1, MELPS7700_OP_IMM,
			    mb == 2 ? ((uint32_t)data[2] | ((uint32_t)data[3] << 8)) : data[2]);
		set_operand(op, 2, MELPS7700_OP_MEM, data[2 + mb]);
		op->op_count = 3;
		break;
	}
	default:
		break;
	}
}

static void fill_groups(melps7700_insn insn, cs_detail *detail)
{
	detail->groups_count = 0;
	switch (insn) {
	case MELPS7700_INS_JMP:
		detail->groups[detail->groups_count++] = MELPS7700_GRP_JUMP;
		break;
	case MELPS7700_INS_JSR:
		detail->groups[detail->groups_count++] = MELPS7700_GRP_CALL;
		break;
	case MELPS7700_INS_RTS:
	case MELPS7700_INS_RTL:
		detail->groups[detail->groups_count++] = MELPS7700_GRP_RET;
		break;
	case MELPS7700_INS_RTI:
		detail->groups[detail->groups_count++] = MELPS7700_GRP_IRET;
		break;
	case MELPS7700_INS_BRK:
		detail->groups[detail->groups_count++] = MELPS7700_GRP_INT;
		break;
	case MELPS7700_INS_BRA:
	case MELPS7700_INS_BPL:
	case MELPS7700_INS_BMI:
	case MELPS7700_INS_BVC:
	case MELPS7700_INS_BVS:
	case MELPS7700_INS_BCC:
	case MELPS7700_INS_BCS:
	case MELPS7700_INS_BNE:
	case MELPS7700_INS_BEQ:
	case MELPS7700_INS_BBS:
	case MELPS7700_INS_BBC:
		detail->groups[detail->groups_count++] = MELPS7700_GRP_JUMP;
		detail->groups[detail->groups_count++] = MELPS7700_GRP_BRANCH_RELATIVE;
		break;
	default:
		break;
	}
}

static bool decode_entry(const char *cell, melps7700_decoded_entry *entry)
{
	char buffer[64];
	char *space;
	const char *ops;
	char *mnemonic;

	if (!cell || !cell[0]) {
		return false;
	}

	strncpy(buffer, cell, sizeof(buffer) - 1);
	buffer[sizeof(buffer) - 1] = '\0';
	mnemonic = buffer;
	entry->flags = 0;

	if (mnemonic[0] == '*') {
		entry->flags |= MELPS7700_FLAG_EXT_7750;
		mnemonic++;
	}

	space = strchr(mnemonic, ' ');
	if (space) {
		*space = '\0';
		ops = space + 1;
	} else {
		ops = "";
	}

	entry->insn = lookup_insn(mnemonic);
	entry->am = lookup_mode(ops);
	return entry->insn != MELPS7700_INS_INVALID;
}

bool MELPS7700_getInstruction(csh ud, const uint8_t *code, size_t code_len,
			      MCInst *MI, uint16_t *size, uint64_t address,
			      void *inst_info)
{
	const char *cell;
	melps7700_decoded_entry entry;
	uint8_t opcode;
	uint8_t prefix_len = 0;
	uint8_t op_bytes;
	cs_struct *handle = MI->csh;
	melps7700_info *info = (melps7700_info *)handle->printer_info;

	if (!code_len) {
		*size = 1;
		return false;
	}

	opcode = code[0];
	if (opcode == 0x42 || opcode == 0x89) {
		if (code_len < 2) {
			*size = 1;
			return false;
		}
		prefix_len = 1;
		opcode = code[1];
		if (code[0] == 0x42) {
			cell = get_table_cell(MELPS7700_PREFIX42_ROWS, opcode);
		} else {
			cell = get_table_cell(MELPS7700_PREFIX89_ROWS, opcode);
		}
	} else {
		cell = get_table_cell(MELPS7700_MAIN_ROWS, opcode);
	}

	if (!decode_entry(cell, &entry)) {
		*size = 1;
		return false;
	}

	if ((entry.flags & MELPS7700_FLAG_EXT_7750) && !(handle->mode & CS_MODE_MELPS7750)) {
		*size = 1;
		return false;
	}

	op_bytes = mode_operand_bytes(entry.am, entry.insn, info);
	/* Software manual 4-24: BRA 80 has an 8-bit displacement, 82 a 16-bit one. */
	if (!prefix_len && opcode == 0x82)
		op_bytes = 2;

	/* Some instructions have extra operand bytes beyond what the
	 * base addressing mode encodes:
	 *   LDM: +1 embedded immediate after the address operand
	 *   MVP/MVN: 2 bytes (src bank, dst bank) with AM_NONE
	 *   PSH/PUL: 1 byte (register mask) with AM_NONE
	 *   PER: 2 bytes (16-bit relative offset) with AM_NONE
	 */
	uint8_t extra = 0;
	switch (entry.insn) {
	case MELPS7700_INS_LDM:  extra = info->long_m ? 2 : 1; break;
	case MELPS7700_INS_MVP:
	case MELPS7700_INS_MVN:
	case MELPS7700_INS_PER:  extra = 2; break;
	case MELPS7700_INS_PSH:
	case MELPS7700_INS_PUL:  extra = 1; break;
	default: break;
	}

	*size = (uint16_t)(1 + prefix_len + op_bytes + extra);
	if (code_len < *size) {
		*size = 1;
		return false;
	}

	MI->address = address;
	MCInst_setOpcode(MI, ((unsigned)entry.insn << 8) | entry.am);
	MCInst_setOpcodePub(MI, entry.insn);

	{
		const uint8_t *op_data = code + 1 + prefix_len;
		uint8_t mask_bytes = info->long_m ? 2 : 1;

		if (entry.insn == MELPS7700_INS_LDM) {
			/* LDM: address bytes first, then M-dependent immediate.
			 * DIR:   [dp]  [imm...]
			 * ABS:   [lo]  [hi]  [imm...]
			 */
			uint8_t addr_bytes = (entry.am == MELPS7700_AM_ABS ||
					      entry.am == MELPS7700_AM_ABS_X) ? 2 : 1;
			if (addr_bytes == 1)
				MCOperand_CreateImm0(MI, op_data[0]);
			else
				MCOperand_CreateImm0(MI, (uint32_t)op_data[0] | ((uint32_t)op_data[1] << 8));
			if (mask_bytes == 2)
				MCOperand_CreateImm0(MI, (uint32_t)op_data[addr_bytes] | ((uint32_t)op_data[addr_bytes + 1] << 8));
			else
				MCOperand_CreateImm0(MI, op_data[addr_bytes]);
		} else if (entry.insn == MELPS7700_INS_MVP || entry.insn == MELPS7700_INS_MVN) {
			MCOperand_CreateImm0(MI, op_data[0]);
			MCOperand_CreateImm0(MI, op_data[1]);
		} else if (entry.insn == MELPS7700_INS_PSH || entry.insn == MELPS7700_INS_PUL) {
			MCOperand_CreateImm0(MI, op_data[0]);
		} else if (entry.insn == MELPS7700_INS_PER) {
			MCOperand_CreateImm0(MI, (uint32_t)op_data[0] | ((uint32_t)op_data[1] << 8));
		} else if (entry.am == MELPS7700_AM_BIT_DIR) {
			/* [dir] [mask...] — M-dependent bitmask */
			MCOperand_CreateImm0(MI, op_data[0]);
			if (mask_bytes == 2)
				MCOperand_CreateImm0(MI, (uint32_t)op_data[1] | ((uint32_t)op_data[2] << 8));
			else
				MCOperand_CreateImm0(MI, op_data[1]);
		} else if (entry.am == MELPS7700_AM_BIT_ABS) {
			/* [abs_lo] [abs_hi] [mask...] — M-dependent bitmask */
			MCOperand_CreateImm0(MI, (uint32_t)op_data[0] | ((uint32_t)op_data[1] << 8));
			if (mask_bytes == 2)
				MCOperand_CreateImm0(MI, (uint32_t)op_data[2] | ((uint32_t)op_data[3] << 8));
			else
				MCOperand_CreateImm0(MI, op_data[2]);
		} else if (entry.am == MELPS7700_AM_BIT_REL_DIR) {
			/* [dir] [mask...] [rel] — M-dependent bitmask + branch */
			MCOperand_CreateImm0(MI, op_data[0]);
			if (mask_bytes == 2)
				MCOperand_CreateImm0(MI, (uint32_t)op_data[1] | ((uint32_t)op_data[2] << 8));
			else
				MCOperand_CreateImm0(MI, op_data[1]);
			MCOperand_CreateImm0(MI, op_data[1 + mask_bytes]);
		} else if (entry.am == MELPS7700_AM_BIT_REL_ABS) {
			/* [abs_lo] [abs_hi] [mask...] [rel] — M-dependent bitmask + branch */
			MCOperand_CreateImm0(MI, (uint32_t)op_data[0] | ((uint32_t)op_data[1] << 8));
			if (mask_bytes == 2)
				MCOperand_CreateImm0(MI, (uint32_t)op_data[2] | ((uint32_t)op_data[3] << 8));
			else
				MCOperand_CreateImm0(MI, op_data[2]);
			MCOperand_CreateImm0(MI, op_data[2 + mask_bytes]);
		} else if (op_bytes == 1) {
			MCOperand_CreateImm0(MI, op_data[0]);
		} else if (op_bytes == 2) {
			MCOperand_CreateImm0(MI, (uint32_t)op_data[0] | ((uint32_t)op_data[1] << 8));
		} else if (op_bytes == 3) {
			MCOperand_CreateImm0(MI, read_u24(op_data));
		}
	}

#ifndef CAPSTONE_DIET
	if (MI->flat_insn->detail) {
		fill_detail(code + 1 + prefix_len, entry.am, entry.insn, MI, info);
		fill_groups(entry.insn, MI->flat_insn->detail);
	}
#endif

	/* Auto-track M/X processor state for subsequent instructions.
	 * M7700 PS register bits: M = bit 5 (0x20), X = bit 4 (0x10).
	 *
	 * CLM (0xD8): Clear M flag → M=0 → 16-bit accumulator → long_m=1
	 * SEM (0xF8): Set M flag   → M=1 → 8-bit accumulator  → long_m=0
	 * CLP #imm:   Clear PS bits specified in immediate
	 * SEP #imm:   Set PS bits specified in immediate
	 *
	 * Note: State persists across cs_disasm_iter() calls via the handle.
	 * Callers can also set initial state via CS_OPT_MODE with
	 * CS_MODE_MELPS7700_LONG_M / CS_MODE_MELPS7700_LONG_X.
	 */
#define MELPS7700_PS_M_BIT 0x20
#define MELPS7700_PS_X_BIT 0x10
	switch (entry.insn) {
	case MELPS7700_INS_CLM:
		info->long_m = 1; /* M=0 → 16-bit accumulator */
		break;
	case MELPS7700_INS_SEM:
		info->long_m = 0; /* M=1 → 8-bit accumulator */
		break;
	case MELPS7700_INS_CLP: {
		/* CLP has 1-byte immediate operand at code[1+prefix_len] */
		uint8_t mask = code[1 + prefix_len];
		if (mask & MELPS7700_PS_M_BIT)
			info->long_m = 1; /* clearing M → 16-bit accum */
		if (mask & MELPS7700_PS_X_BIT)
			info->long_x = 0; /* clearing X → 16-bit index (long_x=0 is default/16-bit) */
		break;
	}
	case MELPS7700_INS_SEP: {
		uint8_t mask = code[1 + prefix_len];
		if (mask & MELPS7700_PS_M_BIT)
			info->long_m = 0; /* setting M → 8-bit accum */
		if (mask & MELPS7700_PS_X_BIT)
			info->long_x = 1; /* setting X → 8-bit index */
		break;
	}
	default:
		break;
	}
#undef MELPS7700_PS_M_BIT
#undef MELPS7700_PS_X_BIT

	return true;
}

void MELPS7700_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id)
{
	unsigned insn_id = (id >> 8) & 0xffff;
	if (insn_id < MELPS7700_INS_ENDING) {
		insn->id = insn_id;
	}
}

const char *MELPS7700_insn_name(csh handle, unsigned int id)
{
#ifdef CAPSTONE_DIET
	return NULL;
#else
	if (id >= ARR_SIZE(InsnNames)) {
		return NULL;
	}
	return InsnNames[id];
#endif
}

const char *MELPS7700_group_name(csh handle, unsigned int id)
{
#ifdef CAPSTONE_DIET
	return NULL;
#else
	if (id >= ARR_SIZE(GroupNames)) {
		return NULL;
	}
	return GroupNames[id];
#endif
}

const char *MELPS7700_reg_name(csh handle, unsigned int reg)
{
#ifdef CAPSTONE_DIET
	return NULL;
#else
	if (reg >= ARR_SIZE(RegNames)) {
		return NULL;
	}
	return RegNames[reg];
#endif
}