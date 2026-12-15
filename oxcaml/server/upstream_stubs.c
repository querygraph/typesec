/* One buffered libcurl request that also returns the final response's
   headers, for the proxy's upstream leg. Typesec_http (oxcaml/http) returns
   only status and body; the proxy needs Content-Type and Content-Encoding
   to decide how to scrub, and passes the other headers through.

   No decompression is requested (CURLOPT_ACCEPT_ENCODING unset), so an
   encoded body arrives encoded and its Content-Encoding is visible: the
   proxy then refuses it instead of passing it on unscrubbed. */
#include <curl/curl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <caml/alloc.h>
#include <caml/fail.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>
#include <caml/threads.h>

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static void global_init(void) { curl_global_init(CURL_GLOBAL_DEFAULT); }

typedef struct { char *data; size_t len, cap; } buf;

static int buf_add(buf *b, const char *p, size_t n) {
  if (b->len + n + 1 > b->cap) {
    size_t cap = b->cap ? b->cap * 2 : 4096;
    while (cap < b->len + n + 1) cap *= 2;
    char *d = realloc(b->data, cap);
    if (!d) return 0;
    b->data = d;
    b->cap = cap;
  }
  memcpy(b->data + b->len, p, n);
  b->len += n;
  return 1;
}

static size_t on_body(char *ptr, size_t size, size_t n, void *userdata) {
  return buf_add(userdata, ptr, size * n) ? size * n : 0;
}

/* Raw header lines of the last response only: a new status line (after a
   redirect or a 1xx) starts over. */
static size_t on_header(char *ptr, size_t size, size_t n, void *userdata) {
  buf *b = userdata;
  size_t len = size * n;
  if (len >= 5 && memcmp(ptr, "HTTP/", 5) == 0) b->len = 0;
  return buf_add(b, ptr, len) ? len : 0;
}

/* typesec_upstream_perform : meth -> url -> header lines -> body -> timeout
   -> (int * string * string, string) result
   Ok (status, raw header block, body) | Error curl message */
CAMLprim value typesec_upstream_perform(value v_meth, value v_url, value v_headers, value v_body, value v_timeout) {
  CAMLparam5(v_meth, v_url, v_headers, v_body, v_timeout);
  CAMLlocal2(result, triple);
  pthread_once(&init_once, global_init);
  char *meth = strdup(String_val(v_meth));
  char *url = strdup(String_val(v_url));
  size_t body_len = caml_string_length(v_body);
  char *body = malloc(body_len + 1);
  memcpy(body, String_val(v_body), body_len);
  struct curl_slist *hdrs = NULL;
  for (mlsize_t i = 0; i < Wosize_val(v_headers); i++)
    hdrs = curl_slist_append(hdrs, String_val(Field(v_headers, i)));
  long timeout = Long_val(v_timeout);
  buf head = {NULL, 0, 0}, resp = {NULL, 0, 0};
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
    if (body_len > 0 || strcmp(meth, "POST") == 0 || strcmp(meth, "PUT") == 0 || strcmp(meth, "PATCH") == 0) {
      curl_easy_setopt(h, CURLOPT_POSTFIELDS, body);
      curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
    }
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, on_body);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &resp);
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
  free(meth);
  free(url);
  free(body);
  if (rc != CURLE_OK) {
    const char *msg = errbuf[0] ? errbuf : curl_easy_strerror(rc);
    free(head.data);
    free(resp.data);
    result = caml_alloc(1, 1);
    Store_field(result, 0, caml_copy_string(msg));
    CAMLreturn(result);
  }
  triple = caml_alloc_tuple(3);
  Store_field(triple, 0, Val_long(status));
  Store_field(triple, 1, caml_alloc_initialized_string(head.len, head.data ? head.data : ""));
  Store_field(triple, 2, caml_alloc_initialized_string(resp.len, resp.data ? resp.data : ""));
  free(head.data);
  free(resp.data);
  result = caml_alloc(1, 0);
  Store_field(result, 0, triple);
  CAMLreturn(result);
}
