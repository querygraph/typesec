/* Minimal libcurl binding for Typesec_http: one blocking request with an
   optional per-chunk OCaml callback. The OCaml runtime is released while
   libcurl works and re-acquired only to deliver a chunk. */
#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <caml/alloc.h>
#include <caml/callback.h>
#include <caml/fail.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>
#include <caml/threads.h>

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static void global_init(void) { curl_global_init(CURL_GLOBAL_DEFAULT); }

typedef struct {
  char *data;
  size_t len, cap;
  value *on_chunk; /* NULL: buffer the body */
  int aborted;
} sink;

typedef struct { char *data; size_t len, cap; } buf;

static int buf_add(buf *b, const char *p, size_t len) {
  if (b->len + len + 1 > b->cap) {
    size_t cap = b->cap ? b->cap * 2 : 1024;
    while (cap < b->len + len + 1) cap *= 2;
    char *d = realloc(b->data, cap);
    if (!d) return 0;
    b->data = d;
    b->cap = cap;
  }
  memcpy(b->data + b->len, p, len);
  b->len += len;
  return 1;
}

/* Keep only the final response's header block: a status line starts a new
   block (redirects, 1xx interim responses). */
static size_t on_header(char *ptr, size_t size, size_t n, void *userdata) {
  buf *b = userdata;
  size_t len = size * n;
  if (len >= 5 && memcmp(ptr, "HTTP/", 5) == 0) b->len = 0;
  return buf_add(b, ptr, len) ? len : 0;
}

static size_t on_write(char *ptr, size_t size, size_t n, void *userdata) {
  sink *s = userdata;
  size_t len = size * n;
  if (s->on_chunk) {
    int keep;
    caml_leave_blocking_section();
    {
      value chunk = caml_alloc_initialized_string(len, ptr);
      value r = caml_callback_exn(*s->on_chunk, chunk);
      keep = !Is_exception_result(r) && Bool_val(r);
    }
    caml_enter_blocking_section();
    if (!keep) { s->aborted = 1; return 0; }
    return len;
  }
  if (s->len + len + 1 > s->cap) {
    size_t cap = (s->cap ? s->cap * 2 : 4096);
    while (cap < s->len + len + 1) cap *= 2;
    char *d = realloc(s->data, cap);
    if (!d) return 0;
    s->data = d;
    s->cap = cap;
  }
  memcpy(s->data + s->len, ptr, len);
  s->len += len;
  return len;
}

/* typesec_http_perform : meth -> url -> headers (string array) -> body
   (string option) -> timeout_s -> on_chunk (string -> bool) option
   -> (int * string * string, string) result
   (Ok (status, header block, body) | Error msg) */
CAMLprim value typesec_http_perform(value v_meth, value v_url, value v_headers, value v_body,
                                    value v_timeout, value v_on_chunk) {
  CAMLparam5(v_meth, v_url, v_headers, v_body, v_timeout);
  CAMLxparam1(v_on_chunk);
  CAMLlocal3(result, pair, cb);
  pthread_once(&init_once, global_init);
  char *meth = strdup(String_val(v_meth));
  char *url = strdup(String_val(v_url));
  char *body = NULL;
  size_t body_len = 0;
  if (Is_some(v_body)) {
    body_len = caml_string_length(Some_val(v_body));
    body = malloc(body_len + 1);
    memcpy(body, String_val(Some_val(v_body)), body_len);
  }
  struct curl_slist *hdrs = NULL;
  for (mlsize_t i = 0; i < Wosize_val(v_headers); i++)
    hdrs = curl_slist_append(hdrs, String_val(Field(v_headers, i)));
  long timeout = Long_val(v_timeout);
  sink s = {NULL, 0, 0, NULL, 0};
  buf head = {NULL, 0, 0};
  if (Is_some(v_on_chunk)) {
    cb = Some_val(v_on_chunk);
    s.on_chunk = &cb;
  }
  char errbuf[CURL_ERROR_SIZE];
  errbuf[0] = 0;
  long status = 0;
  CURLcode rc;
  caml_enter_blocking_section();
  CURL *h = curl_easy_init();
  if (!h) {
    rc = CURLE_FAILED_INIT;
  } else {
    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, meth);
    if (strcmp(meth, "HEAD") == 0) curl_easy_setopt(h, CURLOPT_NOBODY, 1L);
    if (body) {
      curl_easy_setopt(h, CURLOPT_POSTFIELDS, body);
      curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
    }
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, on_write);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &s);
    curl_easy_setopt(h, CURLOPT_HEADERFUNCTION, on_header);
    curl_easy_setopt(h, CURLOPT_HEADERDATA, &head);
    curl_easy_setopt(h, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(h, CURLOPT_MAXREDIRS, 10L);
    if (timeout > 0) curl_easy_setopt(h, CURLOPT_TIMEOUT, timeout);
    rc = curl_easy_perform(h);
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(h);
  }
  caml_leave_blocking_section();
  curl_slist_free_all(hdrs);
  free(meth); free(url); free(body);
  if (rc != CURLE_OK && !s.aborted) {
    const char *msg = errbuf[0] ? errbuf : curl_easy_strerror(rc);
    free(s.data);
    free(head.data);
    result = caml_alloc(1, 1);
    Store_field(result, 0, caml_copy_string(msg));
    CAMLreturn(result);
  }
  pair = caml_alloc_tuple(3);
  Store_field(pair, 0, Val_long(status));
  Store_field(pair, 1, caml_alloc_initialized_string(head.len, head.data ? head.data : ""));
  Store_field(pair, 2, caml_alloc_initialized_string(s.len, s.data ? s.data : ""));
  free(s.data);
  free(head.data);
  result = caml_alloc(1, 0);
  Store_field(result, 0, pair);
  CAMLreturn(result);
}

CAMLprim value typesec_http_perform_bc(value *argv, int argc) {
  (void)argc;
  return typesec_http_perform(argv[0], argv[1], argv[2], argv[3], argv[4], argv[5]);
}
