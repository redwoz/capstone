#ifndef CAPSTONE_MELPS7700_INSTPRINTER_H
#define CAPSTONE_MELPS7700_INSTPRINTER_H

#include "../../utils.h"

void MELPS7700_printInst(MCInst *MI, struct SStream *O, void *PrinterInfo);

#endif