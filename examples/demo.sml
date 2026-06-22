(* sml-sanitize demo: feed several untrusted, XSS-laden HTML fragments through
   the default allowlist policy and print the cleaned output. All inputs are
   fixed, so the output is fully deterministic and byte-identical across MLton
   and Poly/ML. *)

fun line s = print (s ^ "\n")

fun show src =
  ( line ("in : " ^ src)
  ; line ("out: " ^ Sanitize.sanitizeDefault src)
  ; line "" )

val () = line "sml-sanitize demo"
val () = line "================="
val () = line ""

val () = List.app show
  [ "<p onclick=\"steal()\">Hello <b>world</b> & <i>welcome</i></p>"
  , "<a href=\"javascript:alert(document.cookie)\">click me</a>"
  , "<a href=\"https://example.com\" title=\"safe\">a real link</a>"
  , "<script>alert(1)</script><p>after the script</p>"
  , "<img src=x onerror=alert(1)><blockquote>quoted</blockquote>"
  , "<iframe src=\"http://evil\">fallback text</iframe>"
  , "<p>5 < 6 && 7 > 3, said \"Bob\"</p>" ]

(* A custom, stricter policy: only <p>, no attributes, no schemes. *)
val strict : Sanitize.policy =
  { allowedTags = ["p"], allowedAttrs = [], allowUrlSchemes = [] }

val () = line "with a strict { p only } policy:"
val () = line ("in : " ^ "<p class=\"x\"><a href=\"http://x\">link</a> kept text</p>")
val () = line ("out: " ^ Sanitize.sanitize strict "<p class=\"x\"><a href=\"http://x\">link</a> kept text</p>")
