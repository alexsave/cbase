// backup_status.c - the one public read of the server's backup status (cbase/backup.h), through the provider.
#include "cbase/backup.h"
#include "cbase/provider.h"
#include "ctx.h"
#include "util/err.h"

#include <string.h>

int cb_backup_read_status(const cb_ctx *ctx, cb_backup_status *out) {
    memset(out, 0, sizeof *out);
    if (ctx && ctx->prov && ctx->prov->backup_status) ctx->prov->backup_status(out);
    return CB_OK;
}
