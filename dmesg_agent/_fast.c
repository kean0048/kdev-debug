#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static int is_word(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') || c == '_';
}
static int is_hex(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}
static int is_digit(unsigned char c) { return c >= '0' && c <= '9'; }

typedef struct { char *buf; size_t len, cap; } Buf;

static int buf_reserve(Buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < b->len + extra) cap *= 2;
    char *p = (char *)PyMem_Realloc(b->buf, cap);
    if (!p) { PyErr_NoMemory(); return -1; }
    b->buf = p; b->cap = cap;
    return 0;
}
static int buf_add(Buf *b, const char *s, size_t n) {
    if (buf_reserve(b, n) < 0) return -1;
    memcpy(b->buf + b->len, s, n);
    b->len += n;
    return 0;
}

/* match functions: return end index (> pos) on match, 0 otherwise */
typedef size_t (*MatchFn)(const unsigned char *, size_t, size_t);

static int left_boundary(const unsigned char *s, size_t p) {
    return p == 0 || !is_word(s[p - 1]);
}
static int right_boundary(const unsigned char *s, size_t n, size_t q) {
    return q >= n || !is_word(s[q]);
}

static size_t m_pci(const unsigned char *s, size_t n, size_t p) {
    if (p + 12 > n || !left_boundary(s, p)) return 0;
    static const int layout[12] = {1,1,1,1,0,1,1,0,1,1,0,1};
    for (int i = 0; i < 12; i++) {
        unsigned char c = s[p + i];
        if (layout[i]) { if (!is_hex(c)) return 0; }
        else {
            char want = (i == 10) ? '.' : ':';
            if (c != (unsigned char)want) return 0;
        }
    }
    size_t q = p + 12;
    if (!right_boundary(s, n, q)) return 0;
    return q;
}
static size_t m_dev(const unsigned char *s, size_t n, size_t p) {
    if (p + 7 > n || !left_boundary(s, p)) return 0;
    static const int layout[7] = {1,1,0,1,1,0,1};
    for (int i = 0; i < 7; i++) {
        unsigned char c = s[p + i];
        if (layout[i]) { if (!is_hex(c)) return 0; }
        else if (c != (i == 2 ? ':' : '.')) return 0;
    }
    size_t q = p + 7;
    if (!right_boundary(s, n, q)) return 0;
    return q;
}
static size_t m_mac(const unsigned char *s, size_t n, size_t p) {
    if (p + 17 > n || !left_boundary(s, p)) return 0;
    for (int g = 0; g < 6; g++) {
        size_t o = p + (size_t)g * 3;
        if (!is_hex(s[o]) || !is_hex(s[o + 1])) return 0;
        if (g < 5 && s[o + 2] != ':') return 0;
    }
    size_t q = p + 17;
    if (!right_boundary(s, n, q)) return 0;
    return q;
}
static size_t m_uuid(const unsigned char *s, size_t n, size_t p) {
    if (p + 36 > n || !left_boundary(s, p)) return 0;
    static const int groups[5] = {8, 4, 4, 4, 12};
    size_t o = p;
    for (int g = 0; g < 5; g++) {
        for (int i = 0; i < groups[g]; i++) {
            if (!is_hex(s[o + i])) return 0;
        }
        o += (size_t)groups[g];
        if (g < 4) { if (s[o] != '-') return 0; o++; }
    }
    if (!right_boundary(s, n, o)) return 0;
    return o;
}
static size_t m_hex(const unsigned char *s, size_t n, size_t p) {
    if (!left_boundary(s, p)) return 0;
    if (p + 2 >= n || s[p] != '0' || s[p + 1] != 'x') return 0;
    size_t q = p + 2;
    while (q < n && is_hex(s[q])) q++;
    if (q == p + 2 || !right_boundary(s, n, q)) return 0;
    return q;
}
static size_t m_dur(const unsigned char *s, size_t n, size_t p) {
    if (!left_boundary(s, p)) return 0;
    size_t q = p;
    if (q >= n || !is_digit(s[q])) return 0;
    while (q < n && is_digit(s[q])) q++;
    if (q + 1 < n && s[q] == '.' && is_digit(s[q + 1])) {
        q++;
        while (q < n && is_digit(s[q])) q++;
    }
    static const char *units[4] = {"ms", "s", "us", "ns"};
    static const size_t ulen[4] = {2, 1, 2, 2};
    for (int i = 0; i < 4; i++) {
        if (q + ulen[i] <= n && memcmp(s + q, units[i], ulen[i]) == 0) {
            size_t e = q + ulen[i];
            if (right_boundary(s, n, e)) return e;
        }
    }
    return 0;
}
static size_t m_num(const unsigned char *s, size_t n, size_t p) {
    if (!left_boundary(s, p)) return 0;
    size_t q = p;
    if (q >= n || !is_digit(s[q])) return 0;
    while (q < n && is_digit(s[q])) q++;
    if (q >= n || s[q] != '.') return 0;
    q++;
    if (q >= n || !is_digit(s[q])) return 0;
    while (q < n && is_digit(s[q])) q++;
    if (!right_boundary(s, n, q)) return 0;
    return q;
}
static size_t m_int(const unsigned char *s, size_t n, size_t p) {
    if (!left_boundary(s, p)) return 0;
    size_t q = p;
    if (q >= n || !is_digit(s[q])) return 0;
    while (q < n && is_digit(s[q])) q++;
    if (!right_boundary(s, n, q)) return 0;
    return q;
}

static int apply_sub(const char *in, size_t n, MatchFn fn, const char *repl,
                     Buf *out) {
    const unsigned char *s = (const unsigned char *)in;
    size_t rlen = strlen(repl);
    size_t i = 0;
    while (i < n) {
        size_t end = fn(s, n, i);
        if (end > i) {
            if (buf_add(out, repl, rlen) < 0) return -1;
            i = end;
        } else {
            if (buf_add(out, in + i, 1) < 0) return -1;
            i++;
        }
    }
    return 0;
}

/* Strip repeated leading "[123.45] " / "kernel: " style prefixes. */
static size_t strip_prefix(const unsigned char *s, size_t n) {
    size_t p = 0;
    size_t consumed = 0;
    for (;;) {
        size_t q = p;
        while (q < n && isspace(s[q])) q++;
        int matched = 0;
        if (q < n && s[q] == '[') {
            size_t r = q + 1;
            while (r < n && isspace(s[r])) r++;
            size_t d0 = r;
            while (r < n && is_digit(s[r])) r++;
            if (r > d0 && r < n && s[r] == '.') {
                r++;
                size_t d1 = r;
                while (r < n && is_digit(s[r])) r++;
                if (r > d1 && r < n && s[r] == ']') {
                    r++;
                    while (r < n && isspace(s[r])) r++;
                    p = r; consumed = r; matched = 1;
                }
            }
        }
        if (!matched) {
            static const char *pfx[3] = {"kernel", "dmesg", "kern"};
            static const size_t plen[3] = {6, 5, 4};
            for (int i = 0; i < 3; i++) {
                size_t l = plen[i];
                if (q + l <= n && memcmp(s + q, pfx[i], l) == 0) {
                    size_t r = q + l;
                    while (r < n && isspace(s[r])) r++;
                    if (r < n && s[r] == ':') {
                        r++;
                        while (r < n && isspace(s[r])) r++;
                        p = r; consumed = r; matched = 1;
                        break;
                    }
                }
            }
        }
        if (!matched) break;
    }
    return consumed;
}

static PyObject *fast_normalize_template(PyObject *self, PyObject *arg) {
    (void)self;
    if (!PyUnicode_Check(arg)) { Py_RETURN_NONE; }
    Py_ssize_t slen = 0;
    const char *raw = PyUnicode_AsUTF8AndSize(arg, &slen);
    if (!raw) return NULL;
    const unsigned char *s = (const unsigned char *)raw;
    size_t n = (size_t)slen;
    for (size_t i = 0; i < n; i++) {
        if (s[i] >= 128) Py_RETURN_NONE;  /* unicode: python fallback */
    }
    /* trim leading/trailing whitespace like str.strip() */
    size_t a = 0, b = n;
    while (a < b && isspace(s[a])) a++;
    while (b > a && isspace(s[b - 1])) b--;
    if (a == b) return PyUnicode_FromStringAndSize("", 0);
    size_t pre = strip_prefix(s + a, b - a);
    const char *cur = raw + a + pre;
    size_t cur_len = (b - a) - pre;

    Buf b1 = {NULL, 0, 0}, b2 = {NULL, 0, 0};
    static const struct { MatchFn fn; const char *repl; } subs[] = {
        {m_pci, "#pci"}, {m_dev, "#dev"}, {m_mac, "#mac"}, {m_uuid, "#uuid"},
        {m_hex, "#hex"}, {m_dur, "#dur"}, {m_num, "#num"}, {m_int, "#"},
    };
    Buf *src = &b1, *dst = &b2;
    if (buf_add(src, cur, cur_len) < 0) goto fail;
    for (size_t k = 0; k < sizeof(subs) / sizeof(subs[0]); k++) {
        dst->len = 0;
        if (apply_sub(src->buf ? src->buf : "", src->len, subs[k].fn,
                      subs[k].repl, dst) < 0) goto fail;
        Buf *tmp = src; src = dst; dst = tmp;
    }
    /* collapse whitespace, lowercase, trim */
    Buf out = {NULL, 0, 0};
    int pending_space = 0;
    for (size_t i = 0; i < src->len; i++) {
        unsigned char c = (unsigned char)src->buf[i];
        if (isspace(c)) { pending_space = (out.len > 0); continue; }
        if (pending_space) { if (buf_add(&out, " ", 1) < 0) goto fail; pending_space = 0; }
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
        if (buf_add(&out, (const char *)&c, 1) < 0) goto fail;
    }
    int letters = 0;
    for (size_t i = 0; i < out.len; i++) {
        unsigned char c = (unsigned char)out.buf[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) letters++;
    }
    if (letters < 6) {
        PyMem_Free(b1.buf); PyMem_Free(b2.buf); PyMem_Free(out.buf);
        return PyUnicode_FromStringAndSize("", 0);
    }
    size_t olen = out.len > 160 ? 160 : out.len;
    PyObject *res = PyUnicode_FromStringAndSize(out.buf, (Py_ssize_t)olen);
    PyMem_Free(b1.buf); PyMem_Free(b2.buf); PyMem_Free(out.buf);
    return res;
fail:
    PyMem_Free(b1.buf); PyMem_Free(b2.buf);
    return NULL;
}

static PyObject *fast_normalize_log_line(PyObject *self, PyObject *arg) {
    (void)self;
    if (!PyUnicode_Check(arg)) { Py_RETURN_NONE; }
    Py_ssize_t slen = 0;
    const char *raw = PyUnicode_AsUTF8AndSize(arg, &slen);
    if (!raw) return NULL;
    const unsigned char *s = (const unsigned char *)raw;
    size_t n = (size_t)slen;
    for (size_t i = 0; i < n; i++) {
        if (s[i] >= 128) Py_RETURN_NONE;
    }
    /* strip repeated leading bracketed prefixes: ^\s*(\[[^\]]*\]\s*)+ */
    size_t p = 0, consumed = 0;
    size_t i = 0;
    while (i < n && isspace(s[i])) i++;
    int any = 0;
    while (i < n && s[i] == '[') {
        size_t close = i + 1;
        while (close < n && s[close] != ']') close++;
        if (close >= n) break;
        size_t q = close + 1;
        while (q < n && isspace(s[q])) q++;
        i = q;
        any = 1;
    }
    if (any) { p = i; consumed = i; }
    (void)consumed;
    const char *cur = raw + p;
    size_t cur_len = n - p;
    Buf out = {NULL, 0, 0};
    int pending_space = 0;
    for (size_t k = 0; k < cur_len; k++) {
        unsigned char c = (unsigned char)cur[k];
        if (isspace(c)) { pending_space = (out.len > 0); continue; }
        if (pending_space) { if (buf_add(&out, " ", 1) < 0) { PyMem_Free(out.buf); return NULL; } pending_space = 0; }
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
        if (buf_add(&out, (const char *)&c, 1) < 0) { PyMem_Free(out.buf); return NULL; }
    }
    PyObject *res = PyUnicode_FromStringAndSize(out.buf ? out.buf : "", (Py_ssize_t)out.len);
    PyMem_Free(out.buf);
    return res;
}

/* ------------------------------------------------------------------ */
/* KB recall gate: one pass over every row, deciding which (row) could */
/* pass search_multi's cheap-similarity gate. Rows the C parser cannot */
/* handle are reported as candidates too, so the Python pass that     */
/* re-scores candidates keeps exact parity.                           */
/* ------------------------------------------------------------------ */

typedef struct { const char *p; size_t n; } Slice;

static int slice_cmp(const void *a, const void *b) {
    const Slice *x = (const Slice *)a, *y = (const Slice *)b;
    size_t m = x->n < y->n ? x->n : y->n;
    int c = memcmp(x->p, y->p, m);
    if (c) return c;
    return (x->n > y->n) - (x->n < y->n);
}

static size_t slice_unique_sorted(Slice *arr, size_t count) {
    if (count < 2) return count;
    qsort(arr, count, sizeof(Slice), slice_cmp);
    size_t u = 1;
    for (size_t i = 1; i < count; i++)
        if (slice_cmp(&arr[i], &arr[u - 1]) != 0) arr[u++] = arr[i];
    return u;
}

/* Stored token/template arrays are written sorted, so most rows need only a
 * linear pass (also dedupes); qsort only when a row violates the order. */
static size_t slice_normalize(Slice *arr, size_t count) {
    if (count < 2) return count;
    int sorted = 1;
    for (size_t i = 1; i < count; i++) {
        if (slice_cmp(&arr[i], &arr[i - 1]) < 0) { sorted = 0; break; }
    }
    if (!sorted) return slice_unique_sorted(arr, count);
    size_t u = 1;
    for (size_t i = 1; i < count; i++)
        if (slice_cmp(&arr[i], &arr[u - 1]) != 0) arr[u++] = arr[i];
    return u;
}


/* Parse a JSON array of strings ("a","b"). -1 on anything else (numbers,
 * \u escapes, malformed): caller must fall back to the Python path.
 * -2 on allocation failure.
 *
 * Escape-free elements are returned as zero-copy slices into `s` itself (the
 * sqlite text buffer lives for the whole call); only escaped elements are
 * materialized into `pool`, which is reset by the caller per row. */
static int parse_str_array(const char *s, size_t n, Buf *pool,
                           Slice *out, size_t max_out, size_t *count) {
    size_t i = 0;
    *count = 0;
    while (i < n && isspace((unsigned char)s[i])) i++;
    if (i >= n || s[i] != '[') return -1;
    i++;
    int seen = 0;
    for (;;) {
        while (i < n && isspace((unsigned char)s[i])) i++;
        if (i >= n) return -1;
        if (s[i] == ']') { i++; break; }
        if (seen) {
            if (s[i] != ',') return -1;
            i++;
            while (i < n && isspace((unsigned char)s[i])) i++;
        }
        if (i >= n || s[i] != '"') return -1;
        i++;
        if (*count >= max_out) return -1;
        size_t start = i;
        size_t escaped_at = 0;  /* 0 = clean, >0 = index of the first backslash */
        while (i < n && s[i] != '"' && s[i] != '\\') i++;
        if (i < n && s[i] == '\\') {
            escaped_at = i;
            /* find the true closing quote, skipping escape pairs */
            while (i < n) {
                if (s[i] == '\\') { i += 2; continue; }
                if (s[i] == '"') break;
                i++;
            }
        }
        if (i >= n || s[i] != '"') return -1;  /* unterminated */
        size_t close = i;  /* closing quote */
        if (!escaped_at) {
            out[(*count)++] = (Slice){ s + start, close - start };
        } else {
            /* decode from escaped_at onward; prefix [start, escaped_at) is plain */
            size_t elem_start = pool->len;
            if (buf_add(pool, s + start, escaped_at - start) < 0) return -2;
            size_t j = escaped_at;
            while (j < close) {
                if (s[j] != '\\') {
                    size_t k = j;
                    while (k < close && s[k] != '\\') k++;
                    if (buf_add(pool, s + j, k - j) < 0) return -2;
                    j = k;
                    continue;
                }
                j++;
                if (j >= close) return -1;
                char e = s[j++];
                const char *repl;
                size_t rl;
                switch (e) {
                    case '"':  repl = "\""; rl = 1; break;
                    case '\\': repl = "\\"; rl = 1; break;
                    case '/':  repl = "/"; rl = 1; break;
                    case 'b':  repl = "\b"; rl = 1; break;
                    case 'f':  repl = "\f"; rl = 1; break;
                    case 'n':  repl = "\n"; rl = 1; break;
                    case 'r':  repl = "\r"; rl = 1; break;
                    case 't':  repl = "\t"; rl = 1; break;
                    default: return -1;  /* \u and anything exotic */
                }
                if (buf_add(pool, repl, rl) < 0) return -2;
            }
            out[(*count)++] = (Slice){ pool->buf + elem_start, pool->len - elem_start };
        }
        i = close + 1;  /* consume the closing quote */
        seen = 1;
    }
    while (i < n && isspace((unsigned char)s[i])) i++;
    if (i != n) return -1;
    return 0;
}

typedef struct {
    const char *fp; size_t fpn;
    Slice *classes, *subs, *tokens, *templates;
    size_t nclasses, nsubs, ntokens, ntemplates;
    int valid;
} KQuery;

/* Borrow the bytes of tuple/list slot `idx` (bytes objects are taken
 * zero-copy — the scan SELECT uses text_factory=bytes; str is UTF-8
 * converted). NULL when absent or not str/bytes. *none is set when the slot
 * holds None (legal for some columns). */
static const char *tuple_str(PyObject *seq, Py_ssize_t idx, size_t *len, int *none) {
    Py_ssize_t n = PySequence_Fast_GET_SIZE(seq);
    *none = 0;
    *len = 0;
    if (idx < 0 || idx >= n) return NULL;
    PyObject *o = PySequence_Fast_GET_ITEM(seq, idx);
    if (o == Py_None) { *none = 1; return NULL; }
    if (PyBytes_Check(o)) {
        *len = (size_t)PyBytes_GET_SIZE(o);
        return PyBytes_AS_STRING(o);
    }
    if (!PyUnicode_Check(o)) return NULL;
    Py_ssize_t l = 0;
    const char *u = PyUnicode_AsUTF8AndSize(o, &l);
    if (!u) { PyErr_Clear(); return NULL; }
    *len = (size_t)l;
    return u;
}

/* Reserve the pool BEFORE appending: the returned slices point into
 * pool->buf, so a realloc during the load would leave earlier slices
 * dangling (which is exactly how the class/template gate could silently
 * miss a match). */
static int load_slice_array(PyObject *seq, Buf *pool, Slice **out, size_t *count) {
    Py_ssize_t m = PySequence_Size(seq);
    if (m < 0) return -1;
    Slice *arr = (Slice *)PyMem_Malloc((size_t)(m ? m : 1) * sizeof(Slice));
    if (!arr) { PyErr_NoMemory(); return -1; }
    size_t total = 0;
    for (Py_ssize_t i = 0; i < m; i++) {
        PyObject *item = PySequence_GetItem(seq, i);
        if (!item) { PyMem_Free(arr); return -1; }
        if (!PyUnicode_Check(item)) { Py_DECREF(item); PyMem_Free(arr); return -1; }
        Py_ssize_t len = 0;
        if (!PyUnicode_AsUTF8AndSize(item, &len)) { Py_DECREF(item); PyMem_Free(arr); return -1; }
        Py_DECREF(item);
        if (len > 0) total += (size_t)len;
    }
    if (total && buf_reserve(pool, total) < 0) { PyMem_Free(arr); return -1; }
    size_t k = 0;
    for (Py_ssize_t i = 0; i < m; i++) {
        PyObject *item = PySequence_GetItem(seq, i);
        if (!item) { PyMem_Free(arr); return -1; }
        Py_ssize_t len = 0;
        const char *utf = PyUnicode_AsUTF8AndSize(item, &len);
        Py_DECREF(item);
        if (!utf) { PyMem_Free(arr); return -1; }
        if (len == 0) continue;
        if (buf_add(pool, utf, (size_t)len) < 0) { PyMem_Free(arr); return -1; }
        arr[k++] = (Slice){ pool->buf + pool->len - (size_t)len, (size_t)len };
    }
    *out = arr;
    *count = k;
    return 0;
}

/* rows: list of tuples as selected by search_multi; queries: list of
 * (fp, classes, subs, tokens, templates) sequences; column indices pick the
 * needed tuple slots. Returns sorted unique candidate row indices. */
static PyObject *fast_kb_gate(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *rows, *queries, *version;
    Py_ssize_t c_sub, c_class, c_fp, c_tok, c_tpl, c_ver;
    if (!PyArg_ParseTuple(args, "OOOnnnnnn", &rows, &queries, &version,
                          &c_sub, &c_class, &c_fp, &c_tok, &c_tpl, &c_ver))
        return NULL;
    PyObject *row_list = PySequence_Fast(rows, "rows must be a sequence");
    if (!row_list) return NULL;
    PyObject *q_list = PySequence_Fast(queries, "queries must be a sequence");
    if (!q_list) { Py_DECREF(row_list); return NULL; }
    Py_ssize_t nrows = PySequence_Fast_GET_SIZE(row_list);
    Py_ssize_t nq = PySequence_Fast_GET_SIZE(q_list);

    const char *vfp = NULL; size_t vfpn = 0;
    if (version && version != Py_None) {
        if (!PyUnicode_Check(version)) {
            Py_DECREF(row_list); Py_DECREF(q_list);
            PyErr_SetString(PyExc_TypeError, "version_filter must be str or None");
            return NULL;
        }
        Py_ssize_t vl = 0;
        vfp = PyUnicode_AsUTF8AndSize(version, &vl);
        if (!vfp) { Py_DECREF(row_list); Py_DECREF(q_list); return NULL; }
        vfpn = (size_t)vl;
    }

    KQuery *qs = (KQuery *)PyMem_Calloc((size_t)(nq ? nq : 1), sizeof(KQuery));
    Buf qpool = {NULL, 0, 0};
    if (!qs) { Py_DECREF(row_list); Py_DECREF(q_list); return PyErr_NoMemory(); }
    /* Pre-pass: one reservation for ALL query slices. Without it, the second
     * array loaded into qpool reallocs and dangles the first array's
     * pointers (which silently breaks the fault-class/template gate). */
    size_t qtotal = 0;
    int qtotal_err = 0;
    for (Py_ssize_t i = 0; i < nq && !qtotal_err; i++) {
        PyObject *q = PySequence_Fast_GET_ITEM(q_list, i);
        PyObject *qt = PySequence_Fast(q, "query must be a sequence");
        if (!qt) { qtotal_err = 1; break; }
        if (PySequence_Fast_GET_SIZE(qt) == 5) {
            for (int f = 1; f < 5; f++) {
                PyObject *seq = PySequence_Fast_GET_ITEM(qt, f);
                Py_ssize_t m = PySequence_Size(seq);
                if (m < 0) { PyErr_Clear(); continue; }
                for (Py_ssize_t j = 0; j < m; j++) {
                    PyObject *item = PySequence_GetItem(seq, j);
                    if (!item) { PyErr_Clear(); continue; }
                    Py_ssize_t len = 0;
                    if (PyUnicode_Check(item) && PyUnicode_AsUTF8AndSize(item, &len) && len > 0)
                        qtotal += (size_t)len;
                    Py_DECREF(item);
                }
            }
        }
        Py_DECREF(qt);
    }
    if (qtotal && buf_reserve(&qpool, qtotal) < 0) {
        PyMem_Free(qs); PyMem_Free(qpool.buf);
        Py_DECREF(row_list); Py_DECREF(q_list);
        return NULL;
    }
    for (Py_ssize_t i = 0; i < nq; i++) {
        PyObject *q = PySequence_Fast_GET_ITEM(q_list, i);
        PyObject *qt = PySequence_Fast(q, "query must be a sequence");
        if (!qt) goto qfail;
        if (PySequence_Fast_GET_SIZE(qt) != 5) { Py_DECREF(qt); PyErr_SetString(PyExc_ValueError, "query needs 5 fields"); goto qfail; }
        PyObject *fp = PySequence_Fast_GET_ITEM(qt, 0);
        if (PyUnicode_Check(fp)) {
            Py_ssize_t fl = 0;
            const char *fu = PyUnicode_AsUTF8AndSize(fp, &fl);
            if (!fu) { Py_DECREF(qt); goto qfail; }
            qs[i].fp = fu; qs[i].fpn = (size_t)fl;
        }
        int ok = 1;
        if (load_slice_array(PySequence_Fast_GET_ITEM(qt, 1), &qpool, &qs[i].classes, &qs[i].nclasses)) ok = 0;
        if (ok && load_slice_array(PySequence_Fast_GET_ITEM(qt, 2), &qpool, &qs[i].subs, &qs[i].nsubs)) ok = 0;
        if (ok && load_slice_array(PySequence_Fast_GET_ITEM(qt, 3), &qpool, &qs[i].tokens, &qs[i].ntokens)) ok = 0;
        if (ok && load_slice_array(PySequence_Fast_GET_ITEM(qt, 4), &qpool, &qs[i].templates, &qs[i].ntemplates)) ok = 0;
        Py_DECREF(qt);
        if (!ok) goto qfail;
        qs[i].nclasses = slice_unique_sorted(qs[i].classes, qs[i].nclasses);
        qs[i].nsubs = slice_unique_sorted(qs[i].subs, qs[i].nsubs);
        qs[i].ntokens = slice_unique_sorted(qs[i].tokens, qs[i].ntokens);
        qs[i].ntemplates = slice_unique_sorted(qs[i].templates, qs[i].ntemplates);
        qs[i].valid = 1;
    }

    char *mark = (char *)PyMem_Calloc((size_t)(nrows > 0 ? nrows : 1), 1);
    if (!mark) { PyMem_Free(qpool.buf); PyMem_Free(qs); Py_DECREF(row_list); Py_DECREF(q_list); return PyErr_NoMemory(); }

    Slice rtok[128], rtpl[32];
    Buf pool = {NULL, 0, 0};
    for (Py_ssize_t r = 0; r < nrows; r++) {
        PyObject *row = PySequence_Fast_GET_ITEM(row_list, r);
        PyObject *rt = PySequence_Fast(row, "row must be a sequence");
        if (!rt) { PyErr_Clear(); mark[r] = 1; continue; }
        int none;
        size_t len;
        /* versioned rows only match their exact version (same rule as Python) */
        const char *vutf = tuple_str(rt, c_ver, &len, &none);
        if (!vutf && !none) { Py_DECREF(rt); mark[r] = 1; continue; }
        if (vutf && len > 0) {
            if (!vfp || len != vfpn || memcmp(vutf, vfp, vfpn) != 0) {
                Py_DECREF(rt);
                continue;  /* not eligible at all */
            }
        }
        const char *row_fp = tuple_str(rt, c_fp, &len, &none);
        if (!row_fp && !none) { Py_DECREF(rt); mark[r] = 1; continue; }
        size_t row_fpn = len;
        const char *row_class = tuple_str(rt, c_class, &len, &none);
        if (!row_class && !none) { Py_DECREF(rt); mark[r] = 1; continue; }
        size_t row_classn = len;
        const char *row_sub = tuple_str(rt, c_sub, &len, &none);
        if (!row_sub && !none) { Py_DECREF(rt); mark[r] = 1; continue; }
        size_t row_subn = len;
        size_t ntok = 0, ntpl = 0;
        pool.len = 0;
        int usable = 1;
        size_t jtok = 0, jtpl = 0;
        const char *ju_tok = tuple_str(rt, c_tok, &jtok, &none);
        int tpl_none = 0;
        const char *ju_tpl = tuple_str(rt, c_tpl, &jtpl, &tpl_none);
        if (!ju_tok) {
            usable = 0;
        } else if (!ju_tpl && !tpl_none) {
            usable = 0;
        } else {
            /* escaped elements are decoded into pool; reserve enough for both
             * raw payloads so no realloc can invalidate earlier slices */
            if ((jtok + jtpl) && buf_reserve(&pool, jtok + jtpl) < 0) {
                Py_DECREF(rt); mark[r] = 1; continue;
            }
            if (parse_str_array(ju_tok, jtok, &pool, rtok, 128, &ntok) < 0) usable = 0;
            if (usable && ju_tpl && parse_str_array(ju_tpl, jtpl, &pool, rtpl, 32, &ntpl) < 0)
                usable = 0;
            /* templates column None -> no stored templates */
        }
        Py_DECREF(rt);
        if (!usable) { mark[r] = 1; continue; }  /* unknown shape: let Python score it */
        ntok = slice_normalize(rtok, ntok);
        ntpl = slice_normalize(rtpl, ntpl);
        Slice cls = { row_class, row_classn }, sub = { row_sub, row_subn };
        for (Py_ssize_t i = 0; i < nq; i++) {
            KQuery *q = &qs[i];
            if (!q->valid) continue;
            /* Gate mirrors search_multi (A/B-calibrated): sim >= 0.20 admits
             * alone; every structural signal (exact fingerprint, tsim >= 0.5
             * template overlap, class, subsystem) needs sim >= 0.15; nothing
             * admits on structure alone. */
            int pass = 0;
            double sim = 0.0;
            if (q->ntokens && ntok) {
                size_t a = 0, b = 0, inter = 0;
                while (a < ntok && b < q->ntokens) {
                    int c = slice_cmp(&rtok[a], &q->tokens[b]);
                    if (c == 0) { inter++; a++; b++; }
                    else if (c < 0) a++; else b++;
                }
                size_t uni = q->ntokens + ntok - inter;
                sim = (inter && uni) ? (double)inter / (double)uni : 0.0;
            }
            if (sim >= 0.20) {
                pass = 1;
            } else if (sim >= 0.15) {
                if (q->fpn && row_fp && row_fpn == q->fpn
                        && memcmp(row_fp, q->fp, q->fpn) == 0)
                    pass = 1;
                if (!pass && ntpl && q->ntemplates) {
                    size_t shared = 0;
                    for (size_t t = 0; t < ntpl; t++)
                        for (size_t u = 0; u < q->ntemplates; u++)
                            if (slice_cmp(&rtpl[t], &q->templates[u]) == 0) { shared++; break; }
                    size_t mn = ntpl < q->ntemplates ? ntpl : q->ntemplates;
                    if (shared && (double)shared / (double)mn >= 0.5) pass = 1;
                }
                if (!pass && row_class)
                    for (size_t t = 0; t < q->nclasses; t++)
                        if (slice_cmp(&q->classes[t], &cls) == 0) { pass = 1; break; }
                if (!pass && row_sub)
                    for (size_t t = 0; t < q->nsubs; t++)
                        if (slice_cmp(&q->subs[t], &sub) == 0) { pass = 1; break; }
            }
            if (pass) { mark[r] = 1; break; }
        }
    }

    PyObject *res = PyList_New(0);
    if (res) {
        for (Py_ssize_t r = 0; r < nrows; r++) {
            if (mark[r]) {
                PyObject *idx = PyLong_FromSsize_t(r);
                if (!idx || PyList_Append(res, idx) < 0) { Py_XDECREF(idx); Py_DECREF(res); res = NULL; break; }
                Py_DECREF(idx);
            }
        }
    }
    PyMem_Free(mark);
    PyMem_Free(pool.buf);
    for (Py_ssize_t i = 0; i < nq; i++) {
        PyMem_Free(qs[i].classes); PyMem_Free(qs[i].subs);
        PyMem_Free(qs[i].tokens); PyMem_Free(qs[i].templates);
    }
    PyMem_Free(qs);
    PyMem_Free(qpool.buf);
    Py_DECREF(row_list);
    Py_DECREF(q_list);
    return res;
qfail:
    for (Py_ssize_t i = 0; i < nq; i++) {
        PyMem_Free(qs[i].classes); PyMem_Free(qs[i].subs);
        PyMem_Free(qs[i].tokens); PyMem_Free(qs[i].templates);
    }
    PyMem_Free(qs);
    PyMem_Free(qpool.buf);
    Py_DECREF(row_list);
    Py_DECREF(q_list);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Triage prefilter: for each signature a list of required literals;  */
/* a line can only match a signature if it (case-insensitively)       */
/* contains one of them. Conservative superset gate: the Python regex */
/* still makes the final call. None = non-ASCII line, caller falls    */
/* back to the full regex set.                                        */
/* ------------------------------------------------------------------ */

typedef struct { char *lit; size_t len; Py_ssize_t sig; } TLiteral;
typedef struct { char *lit; size_t len; } GLiteral;

static TLiteral *t_lits = NULL;
static size_t t_count = 0;
static Py_ssize_t t_sig_count = 0;
static char *t_sig_seen = NULL;  /* sigs that have literals registered */
static GLiteral *g_lits = NULL;
static size_t g_count = 0;
static char *t_scratch = NULL;
static size_t t_scratch_cap = 0;

static int ascii_find(const char *hay, size_t hn, const char *needle, size_t nn) {
    if (nn == 0 || nn > hn) return 0;
    char first = needle[0];
    for (size_t i = 0; i + nn <= hn; ) {
        const char *p = (const char *)memchr(hay + i, first, hn - i - nn + 1);
        if (!p) return 0;
        if (memcmp(p, needle, nn) == 0) return 1;
        i = (size_t)(p - hay) + 1;
    }
    return 0;
}

static PyObject *fast_triage_prepare(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *entries, *generic;
    if (!PyArg_ParseTuple(args, "OO", &entries, &generic)) return NULL;
    /* free previous */
    for (size_t i = 0; i < t_count; i++) PyMem_Free(t_lits[i].lit);
    PyMem_Free(t_lits); t_lits = NULL; t_count = 0; t_sig_count = 0;
    for (size_t i = 0; i < g_count; i++) PyMem_Free(g_lits[i].lit);
    PyMem_Free(g_lits); g_lits = NULL; g_count = 0;

    Py_ssize_t m = PySequence_Size(entries);
    if (m < 0) return NULL;
    for (Py_ssize_t i = 0; i < m; i++) {
        PyObject *e = PySequence_GetItem(entries, i);
        if (!e) return NULL;
        PyObject *et = PySequence_Fast(e, "entry must be (sig, literals)");
        Py_DECREF(e);
        if (!et) return NULL;
        if (PySequence_Fast_GET_SIZE(et) != 2) { Py_DECREF(et); PyErr_SetString(PyExc_ValueError, "entry needs 2 fields"); return NULL; }
        Py_ssize_t sig = PyLong_AsSsize_t(PySequence_Fast_GET_ITEM(et, 0));
        if (sig < 0 && PyErr_Occurred()) { Py_DECREF(et); return NULL; }
        if (sig + 1 > t_sig_count) t_sig_count = sig + 1;
        PyObject *lits = PySequence_Fast_GET_ITEM(et, 1);
        PyObject *lt = PySequence_Fast(lits, "literals must be a sequence");
        if (!lt) { Py_DECREF(et); return NULL; }
        Py_ssize_t k = PySequence_Fast_GET_SIZE(lt);
        for (Py_ssize_t j = 0; j < k; j++) {
            PyObject *lo = PySequence_Fast_GET_ITEM(lt, j);
            if (!PyUnicode_Check(lo)) { Py_DECREF(lt); Py_DECREF(et); PyErr_SetString(PyExc_TypeError, "literal must be str"); return NULL; }
            Py_ssize_t ll = 0;
            const char *lu = PyUnicode_AsUTF8AndSize(lo, &ll);
            if (!lu) { Py_DECREF(lt); Py_DECREF(et); return NULL; }
            if (ll == 0) continue;
            char *dup = (char *)PyMem_Malloc((size_t)ll);
            if (!dup) { Py_DECREF(lt); Py_DECREF(et); return PyErr_NoMemory(); }
            memcpy(dup, lu, (size_t)ll);
            for (size_t z = 0; z < (size_t)ll; z++) {
                unsigned char c = (unsigned char)dup[z];
                if (c >= 'A' && c <= 'Z') dup[z] = (char)(c + 32);
            }
            TLiteral *nl = (TLiteral *)PyMem_Realloc(t_lits, (t_count + 1) * sizeof(TLiteral));
            if (!nl) { PyMem_Free(dup); Py_DECREF(lt); Py_DECREF(et); return PyErr_NoMemory(); }
            t_lits = nl;
            t_lits[t_count++] = (TLiteral){ dup, (size_t)ll, sig };
        }
        Py_DECREF(lt);
        Py_DECREF(et);
    }
    Py_ssize_t gm = PySequence_Size(generic);
    if (gm < 0) return NULL;
    for (Py_ssize_t j = 0; j < gm; j++) {
        PyObject *lo = PySequence_GetItem(generic, j);
        if (!lo) return NULL;
        if (!PyUnicode_Check(lo)) { Py_DECREF(lo); PyErr_SetString(PyExc_TypeError, "literal must be str"); return NULL; }
        Py_ssize_t ll = 0;
        const char *lu = PyUnicode_AsUTF8AndSize(lo, &ll);
        Py_DECREF(lo);
        if (!lu) return NULL;
        if (ll == 0) continue;
        char *dup = (char *)PyMem_Malloc((size_t)ll);
        if (!dup) return PyErr_NoMemory();
        memcpy(dup, lu, (size_t)ll);
        for (size_t z = 0; z < (size_t)ll; z++) {
            unsigned char c = (unsigned char)dup[z];
            if (c >= 'A' && c <= 'Z') dup[z] = (char)(c + 32);
        }
        GLiteral *nl = (GLiteral *)PyMem_Realloc(g_lits, (g_count + 1) * sizeof(GLiteral));
        if (!nl) { PyMem_Free(dup); return PyErr_NoMemory(); }
        g_lits = nl;
        g_lits[g_count++] = (GLiteral){ dup, (size_t)ll };
    }
    /* max sig index for the per-call mark buffer */
    for (size_t i = 0; i < t_count; i++)
        if (t_lits[i].sig + 1 > t_sig_count) t_sig_count = t_lits[i].sig + 1;
    PyMem_Free(t_sig_seen);
    t_sig_seen = (char *)PyMem_Calloc((size_t)(t_sig_count > 0 ? t_sig_count : 1), 1);
    if (!t_sig_seen) return PyErr_NoMemory();
    for (size_t i = 0; i < t_count; i++) t_sig_seen[t_lits[i].sig] = 1;
    Py_RETURN_NONE;
}

static PyObject *fast_triage_scan(PyObject *self, PyObject *arg) {
    (void)self;
    if (t_count == 0) Py_RETURN_NONE;  /* prepare never ran: full regex path */
    if (!PyUnicode_Check(arg)) Py_RETURN_NONE;
    Py_ssize_t slen = 0;
    const char *raw = PyUnicode_AsUTF8AndSize(arg, &slen);
    if (!raw) return NULL;
    size_t n = (size_t)slen;
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)raw[i] >= 128) Py_RETURN_NONE;  /* unicode: full regex path */
    }
    if (n + 1 > t_scratch_cap) {
        size_t cap = t_scratch_cap ? t_scratch_cap : 256;
        while (cap < n + 1) cap *= 2;
        char *p = (char *)PyMem_Realloc(t_scratch, cap);
        if (!p) return PyErr_NoMemory();
        t_scratch = p; t_scratch_cap = cap;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)raw[i];
        t_scratch[i] = (char)((c >= 'A' && c <= 'Z') ? c + 32 : c);
    }

    char hit[256];
    if (t_sig_count > (Py_ssize_t)sizeof(hit)) {
        PyErr_SetString(PyExc_RuntimeError, "too many triage signatures");
        return NULL;
    }
    /* signatures without registered literals are always candidates */
    for (Py_ssize_t s = 0; s < t_sig_count; s++)
        hit[s] = (t_sig_seen && !t_sig_seen[s]) ? 1 : 0;
    for (size_t i = 0; i < t_count; i++) {
        if (!hit[t_lits[i].sig] && ascii_find(t_scratch, n, t_lits[i].lit, t_lits[i].len))
            hit[t_lits[i].sig] = 1;
    }
    PyObject *tup = PyTuple_New(t_sig_count);
    if (!tup) return NULL;
    Py_ssize_t k = 0;
    for (Py_ssize_t s = 0; s < t_sig_count; s++) {
        if (hit[s]) {
            PyObject *idx = PyLong_FromSsize_t(s);
            if (!idx || PyTuple_SetItem(tup, k++, idx) < 0) { Py_XDECREF(idx); Py_DECREF(tup); return NULL; }
        }
    }
    if (k < t_sig_count && _PyTuple_Resize(&tup, k) < 0) return NULL;
    long generic = 0;
    for (size_t i = 0; i < g_count; i++) {
        if (ascii_find(t_scratch, n, g_lits[i].lit, g_lits[i].len)) { generic = 1; break; }
    }
    return Py_BuildValue("Nl", tup, generic);
}

static PyMethodDef FastMethods[] = {
    {"normalize_template", fast_normalize_template, METH_O,
     "Normalize a kernel log line into its message template (ASCII; None = fallback)."},
    {"normalize_log_line", fast_normalize_log_line, METH_O,
     "Normalize a log line for evidence matching (ASCII; None = fallback)."},
    {"kb_gate", fast_kb_gate, METH_VARARGS,
     "search_multi scan gate: candidate row indices that could pass the cheap-similarity gate."},
    {"triage_prepare", fast_triage_prepare, METH_VARARGS,
     "Register triage signature required-literals and generic-level literals."},
    {"triage_scan", fast_triage_scan, METH_O,
     "Triage prefilter: (candidate signature indices, generic-level hit); None for non-ASCII."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef fastmodule = {
    PyModuleDef_HEAD_INIT, "_fast", "C accelerators for dmesg-agent", -1, FastMethods
};

PyMODINIT_FUNC PyInit__fast(void) { return PyModule_Create(&fastmodule); }
