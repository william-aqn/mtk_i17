#pragma once
#include <stddef.h>
void *calloc(size_t, size_t);
void free(void *);
void exit(int) __attribute__((noreturn));
#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
