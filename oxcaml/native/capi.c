/* C ABI for the OxCaml TypeSec runtime.
 *
 *   char *typesec_call(const char *op, const char *json);  -- returns JSON
 *   void  typesec_free(char *);
 *
 * The OCaml runtime starts on the first call. Each call registers the calling
 * thread with the runtime and holds the runtime lock for the duration, so
 * calls from any Python thread are serialized. Python loads this library with
 * ctypes.PyDLL, which also keeps the GIL held across a call. */
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#define CAML_NAME_SPACE
#include <caml/mlvalues.h>
#include <caml/callback.h>
#include <caml/memory.h>
#include <caml/alloc.h>
#include <caml/threads.h>

static pthread_once_t started = PTHREAD_ONCE_INIT;

static void start_runtime(void) {
  char *argv[] = {"typesec_native", NULL};
  caml_startup(argv);
  caml_release_runtime_system();
}

char *typesec_call(const char *op, const char *input) {
  pthread_once(&started, start_runtime);
  caml_c_thread_register();
  caml_acquire_runtime_system();
  char *out;
  {
    CAMLparam0();
    CAMLlocal3(vop, vin, res);
    const value *f = caml_named_value("typesec_call");
    vop = caml_copy_string(op);
    vin = caml_copy_string(input);
    res = caml_callback2_exn(*f, vop, vin);
    if (Is_exception_result(res))
      out = strdup("{\"err\":{\"type\":\"RuntimeError\",\"msg\":\"typesec native runtime raised an exception\"}}");
    else
      out = strdup(String_val(res));
    CAMLdrop;
  }
  caml_release_runtime_system();
  return out;
}

void typesec_free(char *p) { free(p); }
