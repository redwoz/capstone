#ifndef CAPSTONE_MELPS7700_MODULE_H
#define CAPSTONE_MELPS7700_MODULE_H

#include "../../utils.h"

cs_err MELPS7700_global_init(cs_struct *ud);
cs_err MELPS7700_option(cs_struct *handle, cs_opt_type type, size_t value);

#endif