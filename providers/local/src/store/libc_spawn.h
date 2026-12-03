// libc_spawn.h - the C library's <spawn.h>.
//
// core/src/spawn.h (the server's child supervisor) has the same name and comes first on the include path, so
// <spawn.h> alone finds that one. include_next skips the directories up to and including this header's own and
// finds the library's.
#include_next <spawn.h>
