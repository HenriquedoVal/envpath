#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "envpath.h"


typedef enum {
    DIAG,
    ADD,
    REM
} Command;


#define ERROR_OUT(program, ...) do {      \
    fprintf(stderr, "envpath: error: ");  \
    fprintf(stderr, __VA_ARGS__);         \
    print_usage(program);                 \
    return 1;                             \
} while (0)


static void print_usage(const char *program)
{
    fprintf(stderr,
            "usage: %s [-v|-h] <cmd> [args]\n"
            "    -v:        Verbose\n"
            "    -h:        Print this help and quit\n"
            "\n"
            "    cmd:       {diag|add|rem}\n"
            "\n"
            "    diag:      Diagnoses Path variable construction.\n"
            "               Takes no args. Dumps info on stderr and\n"
            "               the sanitized updated Path on stdout\n"
            "\n"
            "    add|rem:   -u[ser]|-m[achine] <path> [-e]\n"
            "               Adds or removes <path> to/from given target\n"
            "               registry. `-e` for exact but case-insensitive\n"
            "               match, that is, do not resolve <path>\n",
            program);
}


int main(int argc, char **argv)
{
    int argv_cursor = 0;
    bool verbose = false;
    bool exact = false;
    Command command = -1;
    Target target = -1;
    char *arg;

    char *program = argv[argv_cursor++];

    if (argv_cursor == argc) ERROR_OUT(program, "no command is provided\n");
    arg = argv[argv_cursor++];

    if (*arg == '-') {
        if      (strcmp("-v", arg) == 0)   verbose = true;
        else if (strcmp("-h", arg) == 0) { print_usage(program); return 1; }
        else    ERROR_OUT(program, "unknown option `%s`\n", arg);

        if (argv_cursor == argc) ERROR_OUT(program, "no command is provided\n");
        arg = argv[argv_cursor++];
    }

    if      (strcmp("diag", arg) == 0) { command = DIAG; goto process; }
    else if (strcmp("add",  arg) == 0)   command = ADD;
    else if (strcmp("rem",  arg) == 0)   command = REM;
    else    ERROR_OUT(program, "unknown command `%s`\n", arg);

    if (argv_cursor == argc) ERROR_OUT(program, "no required option is provided\n");
    arg = argv[argv_cursor++];

    if      (strcmp("-u", arg) == 0 || strcmp("-user", arg) == 0)    target = USER;
    else if (strcmp("-m", arg) == 0 || strcmp("-machine", arg) == 0) target = MACHINE;
    else    ERROR_OUT(program, "unknown option `%s`\n", arg);

    if (argv_cursor == argc) ERROR_OUT(program, "no required path is provided\n");
    char *path = argv[argv_cursor++];

    if (argv_cursor < argc && strcmp("-e", argv[argv_cursor]) == 0) {
        exact = true;
        argv_cursor++;
    }

process:
    if (argv_cursor < argc)
        fprintf(stderr,
                "envpath: warning: unused arguments starting on `%s`\n",
                argv[argv_cursor]);

    set_std_outputs();

    bool success = false;
    switch (command) {
        case DIAG:
            success = diagnose(verbose);
            break;

        case ADD:
            success = add_path(target, path, verbose, exact);
            break;

        case REM:
            success = remove_path(target, path, verbose, exact);
            break;

        default:
            assert(0 && "Unreachable");
    }

    return success ? 0 : 1;
}
