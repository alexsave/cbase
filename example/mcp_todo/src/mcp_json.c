// mcp_json.c - the Model Context Protocol's JSON-RPC (mcp_json.h): every JSON shape of the MCP route, over the
// platform's writer and reader (util/json.h). This is the product's one JSON file (APP_JSON_FILES in the
// Makefile); the JSON gate reads every other file of the product for JSON.
#include "mcp_json.h"

#include "util/json.h"

#include <string.h>

// ---- reading -----------------------------------------------------------------------------------------

mcp_kind mcp_parse(const char *body, size_t n, mcp_msg *out) {
    memset(out, 0, sizeof *out);
    if (!body || n == 0 || !cb_json_valid(body, n)) {
        out->bad_json = true;
        return MCP_BAD;
    }
    cb_span root;
    if (cb_json_find(body, n, "", &root) != CB_JSON_OBJ) return MCP_BAD;   // a batch (an array) or a scalar

    cb_span id;
    cb_json_type it = cb_json_find(body, n, "id", &id);
    bool has_id = false;
    if (it == CB_JSON_NUM || it == CB_JSON_STR) {
        if (id.n >= sizeof out->id) return MCP_BAD;
        memcpy(out->id, id.p, id.n);
        out->id[id.n] = 0;
        has_id = true;
    } else if (it != CB_JSON_MISSING) {
        return MCP_BAD;   // null, a bool, an object or an array is no id
    }

    if (cb_json_find(body, n, "method", NULL) == CB_JSON_MISSING) {
        // A client's answer to a request of ours (this server sends none), or nothing at all.
        return cb_json_find(body, n, "result", NULL) != CB_JSON_MISSING || cb_json_find(body, n, "error", NULL) != CB_JSON_MISSING
                   ? MCP_RESPONSE
                   : MCP_BAD;
    }
    if (!cb_json_get_str(body, n, "method", out->method, sizeof out->method) || !out->method[0]) return MCP_BAD;
    cb_json_get_str(body, n, "params.protocolVersion", out->protocol_version, sizeof out->protocol_version);
    cb_json_get_str(body, n, "params.name", out->tool, sizeof out->tool);
    cb_span t;
    if (cb_json_find(body, n, "params.arguments.text", &t) == CB_JSON_STR) {
        out->text_given = true;
        if (!cb_json_get_str(body, n, "params.arguments.text", out->text, sizeof out->text)) {
            out->text[0] = 0;
            out->text_too_long = true;
        }
    }
    return has_id ? MCP_REQUEST : MCP_NOTIFICATION;
}

// ---- writing -----------------------------------------------------------------------------------------

// {"jsonrpc":"2.0","id":<id>, then the caller's member, then the object's end.
static void open_reply(cb_jw *w, cb_buf *b, const char *id) {
    cb_jw_init(w, b);
    cb_jw_obj(w);
    cb_jw_kstr(w, "jsonrpc", "2.0");
    cb_jw_key(w, "id");
    if (id && id[0]) cb_jw_raw(w, id, strlen(id));
    else cb_jw_null(w);
}

void mcp_write_initialize(cb_buf *b, const char *id, const char *protocol_version) {
    cb_jw w;
    open_reply(&w, b, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "protocolVersion", protocol_version);
    cb_jw_key(&w, "capabilities");
    cb_jw_obj(&w);
    cb_jw_key(&w, "tools");
    cb_jw_obj(&w);
    cb_jw_end(&w);
    cb_jw_end(&w);
    cb_jw_key(&w, "serverInfo");
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "name", "mcp-todo");
    cb_jw_kstr(&w, "version", "1.0.0");
    cb_jw_end(&w);
    cb_jw_end(&w);
    cb_jw_end(&w);
}

void mcp_write_empty_result(cb_buf *b, const char *id) {
    cb_jw w;
    open_reply(&w, b, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    cb_jw_end(&w);
    cb_jw_end(&w);
}

// One tool: its name, its description and its input schema (an object of the properties named, with `required`).
static void tool(cb_jw *w, const char *name, const char *description, const char *prop, const char *prop_text) {
    cb_jw_obj(w);
    cb_jw_kstr(w, "name", name);
    cb_jw_kstr(w, "description", description);
    cb_jw_key(w, "inputSchema");
    cb_jw_obj(w);
    cb_jw_kstr(w, "type", "object");
    cb_jw_key(w, "properties");
    cb_jw_obj(w);
    if (prop) {
        cb_jw_key(w, prop);
        cb_jw_obj(w);
        cb_jw_kstr(w, "type", "string");
        cb_jw_kstr(w, "description", prop_text);
        cb_jw_kint(w, "maxLength", MCP_TEXT_MAX);
        cb_jw_end(w);
    }
    cb_jw_end(w);
    if (prop) {
        cb_jw_key(w, "required");
        cb_jw_arr(w);
        cb_jw_str(w, prop);
        cb_jw_end(w);
    }
    cb_jw_end(w);
    cb_jw_end(w);
}

void mcp_write_tools_list(cb_buf *b, const char *id) {
    cb_jw w;
    open_reply(&w, b, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    cb_jw_key(&w, "tools");
    cb_jw_arr(&w);
    tool(&w, "add_todo", "Adds an item to the signed-in person's todo list.", "text", "What there is to do.");
    tool(&w, "list_todos", "Lists the signed-in person's todo items, oldest first.", NULL, NULL);
    cb_jw_end(&w);
    cb_jw_end(&w);
    cb_jw_end(&w);
}

void mcp_write_tool_text(cb_buf *b, const char *id, const char *text, bool is_error) {
    cb_jw w;
    open_reply(&w, b, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    cb_jw_key(&w, "content");
    cb_jw_arr(&w);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "type", "text");
    cb_jw_kstr(&w, "text", text);
    cb_jw_end(&w);
    cb_jw_end(&w);
    cb_jw_kbool(&w, "isError", is_error);
    cb_jw_end(&w);
    cb_jw_end(&w);
}

void mcp_write_error(cb_buf *b, const char *id, int code, const char *message) {
    cb_jw w;
    open_reply(&w, b, id);
    cb_jw_key(&w, "error");
    cb_jw_obj(&w);
    cb_jw_kint(&w, "code", code);
    cb_jw_kstr(&w, "message", message);
    cb_jw_end(&w);
    cb_jw_end(&w);
}
