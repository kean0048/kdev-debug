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

static PyMethodDef FastMethods[] = {
    {"normalize_template", fast_normalize_template, METH_O,
     "Normalize a kernel log line into its message template (ASCII; None = fallback)."},
    {"normalize_log_line", fast_normalize_log_line, METH_O,
     "Normalize a log line for evidence matching (ASCII; None = fallback)."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef fastmodule = {
    PyModuleDef_HEAD_INIT, "_fast", "C accelerators for dmesg-agent", -1, FastMethods
};

PyMODINIT_FUNC PyInit__fast(void) { return PyModule_Create(&fastmodule); }
