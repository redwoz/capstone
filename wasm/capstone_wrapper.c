/*
 * Capstone WASM wrapper
 *
 * Thin C wrapper that re-exports Capstone API functions for Emscripten and
 * provides helper functions for reading cs_insn fields from JavaScript.
 *
 * The Capstone library functions (cs_open, cs_disasm, etc.) are exported
 * directly via EXPORTED_FUNCTIONS in the emcc link step.  This file adds
 * convenience accessors so JavaScript can read cs_insn struct members
 * without hard-coding struct offsets (which vary by platform/compiler).
 */

#include <capstone/capstone.h>
#include <stdint.h>
#include <stddef.h>
#include <emscripten/emscripten.h>

/* ── cs_insn field accessors ─────────────────────────────────────────── */

EMSCRIPTEN_KEEPALIVE
size_t cs_insn_sizeof(void)
{
	return sizeof(cs_insn);
}

EMSCRIPTEN_KEEPALIVE
unsigned int cs_insn_id(const cs_insn *insn)
{
	return insn->id;
}

EMSCRIPTEN_KEEPALIVE
uint32_t cs_insn_address(const cs_insn *insn)
{
	/* MELPS7700 has a 16-bit address space (max 0xFFFF), so 32 bits
	   is more than sufficient and avoids BigInt on the JS side. */
	return (uint32_t)insn->address;
}

EMSCRIPTEN_KEEPALIVE
uint16_t cs_insn_size(const cs_insn *insn)
{
	return insn->size;
}

EMSCRIPTEN_KEEPALIVE
const uint8_t *cs_insn_bytes(const cs_insn *insn)
{
	return insn->bytes;
}

EMSCRIPTEN_KEEPALIVE
const char *cs_insn_mnemonic(const cs_insn *insn)
{
	return insn->mnemonic;
}

EMSCRIPTEN_KEEPALIVE
const char *cs_insn_op_str(const cs_insn *insn)
{
	return insn->op_str;
}

/* ── cs_insn pointer arithmetic ──────────────────────────────────────── */

/* Return pointer to the Nth instruction in a cs_disasm result array. */
EMSCRIPTEN_KEEPALIVE
const cs_insn *cs_insn_index(const cs_insn *insns, size_t index)
{
	return &insns[index];
}
