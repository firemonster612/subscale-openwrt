/* Go's opt.Bool: unset, false or true. A struct that packs one keeps it in a uint8_t. */
#ifndef SUBSCALE_OPT_BOOL_H
#define SUBSCALE_OPT_BOOL_H

enum opt_bool {
    OPT_UNSET,
    OPT_FALSE,
    OPT_TRUE,
    OPT_NULL /* explicitly unset; distinct from empty when marshaled with omitempty */
};
#endif
