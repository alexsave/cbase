// mcp_json.h - the Model Context Protocol's JSON-RPC, in and out (src/mcp_json.c holds every shape: MCP is a
// foreign format, so its JSON lives in this one file, the product's own JSON file in the sense of DESIGN.md
// "Where JSON is tolerated" item 3, named to the gate by APP_JSON_FILES).
//
// The request a client POSTs is one JSON-RPC message (a batch is refused: the revisions this server speaks,
// 2025-06-18 and later, dropped batching). mcp_parse reads it into a struct, the mcp_write_* functions write
// the answers; the route (mcp_todo_app.c) holds the rules and never sees JSON.
#ifndef MCP_JSON_H
#define MCP_JSON_H

#include "util/str.h"

#include <stdbool.h>
#include <stddef.h>

#define MCP_ID_MAX      64     // a request id as written (a number, or a string with its quotes)
#define MCP_METHOD_MAX  64
#define MCP_VERSION_MAX 32
#define MCP_TOOL_MAX    32
#define MCP_TEXT_MAX    500    // the text of a todo, bytes

typedef enum {
    MCP_BAD = 0,          // not one JSON-RPC message this server answers (invalid JSON, a batch, no usable method)
    MCP_REQUEST,          // has an id: answered with a result or an error
    MCP_NOTIFICATION,     // no id: answered 202
    MCP_RESPONSE,         // a client's answer to a request of ours (it has no method): answered 202
} mcp_kind;

typedef struct {
    mcp_kind kind;
    bool     bad_json;                     // MCP_BAD because the body is not JSON at all (-32700; else -32600)
    char     id[MCP_ID_MAX];               // the id exactly as sent (raw JSON), "" for a notification
    char     method[MCP_METHOD_MAX];
    char     protocol_version[MCP_VERSION_MAX];   // initialize: params.protocolVersion, "" when absent
    char     tool[MCP_TOOL_MAX];           // tools/call: params.name
    char     text[MCP_TEXT_MAX + 1];       // tools/call: params.arguments.text ("" when absent)
    bool     text_given;                   // arguments.text was a string
    bool     text_too_long;                // arguments.text was a string that did not fit
} mcp_msg;

// Reads one message. MCP_BAD leaves what it could not read to the caller: a request whose id is readable but is
// otherwise wrong is still MCP_REQUEST (the route answers -32601 or -32602), only a body that is no message at
// all is MCP_BAD (the route answers -32700 or -32600 with a null id).
mcp_kind mcp_parse(const char *body, size_t n, mcp_msg *out);

// JSON-RPC error codes the route uses.
#define MCP_ERR_PARSE     (-32700)
#define MCP_ERR_INVALID   (-32600)
#define MCP_ERR_NO_METHOD (-32601)
#define MCP_ERR_PARAMS    (-32602)

// The answers, each a whole JSON-RPC response appended to b (id is raw JSON, "" or NULL for null).
void mcp_write_initialize(cb_buf *b, const char *id, const char *protocol_version);
void mcp_write_empty_result(cb_buf *b, const char *id);   // ping: {}
void mcp_write_tools_list(cb_buf *b, const char *id);
// A tool's answer: one text block; is_error marks a tool that ran and failed (the model reads it).
void mcp_write_tool_text(cb_buf *b, const char *id, const char *text, bool is_error);
void mcp_write_error(cb_buf *b, const char *id, int code, const char *message);

#endif
