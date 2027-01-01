#pragma once
#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
#error "Provide a target-specific assertion handler for debug builds"
#endif
