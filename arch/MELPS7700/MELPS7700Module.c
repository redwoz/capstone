#ifdef CAPSTONE_HAS_MELPS7700

#include "MELPS7700Disassembler.h"
#include "MELPS7700InstPrinter.h"
#include "MELPS7700Module.h"

cs_err MELPS7700_global_init(cs_struct *ud)
{
	melps7700_info *info;

	info = cs_mem_malloc(sizeof(*info));
	if (!info) {
		return CS_ERR_MEM;
	}
	/* Hardware reset state: M=1 (8-bit accum), X=0 (16-bit index).
	 * long_m/long_x represent "use 16-bit operands" for each class. */
	info->long_m = 0;
	info->long_x = 0;

	ud->printer = MELPS7700_printInst;
	ud->printer_info = info;
	ud->insn_id = MELPS7700_get_insn_id;
	ud->insn_name = MELPS7700_insn_name;
	ud->group_name = MELPS7700_group_name;
	ud->disasm = MELPS7700_getInstruction;
	ud->reg_name = MELPS7700_reg_name;

	if (ud->mode) {
		MELPS7700_option(ud, CS_OPT_MODE, ud->mode);
	}

	return CS_ERR_OK;
}

cs_err MELPS7700_option(cs_struct *handle, cs_opt_type type, size_t value)
{
	melps7700_info *info = (melps7700_info *)handle->printer_info;
	switch (type) {
	default:
		break;
	case CS_OPT_MODE:
		info->long_m = (value & CS_MODE_MELPS7700_LONG_M) ? 1 : 0;
		info->long_x = (value & CS_MODE_MELPS7700_LONG_X) ? 1 : 0;
		handle->mode = (cs_mode)value;
		break;
	}
	return CS_ERR_OK;
}

#endif