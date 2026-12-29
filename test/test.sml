(* test.sml -- canonical sanitizer vectors (real XSS payloads).

   Every expected string is computed by hand from the documented policy so the
   suite pins exact, byte-identical output under MLton and Poly/ML. *)

structure Tests =
struct
  open Harness

  val d = Sanitize.sanitizeDefault

  (* A policy that keeps <img> (with src/alt) so attribute-level stripping can
     be observed rather than the whole element vanishing. *)
  val imgPolicy : Sanitize.policy =
    { allowedTags     = ["img","p","a"]
    , allowedAttrs    = [("img", ["src","alt"]), ("a", ["href"])]
    , allowUrlSchemes = ["http","https"] }

  fun suiteUrls () =
    ( section "url / scheme neutralisation"
    ; checkString "javascript: href dropped"
        ("<a>x</a>", d "<a href=\"javascript:alert(1)\">x</a>")
    ; checkString "javascript via numeric entity dropped"
        ("<a>x</a>", d "<a href=\"java&#115;cript:alert(1)\">x</a>")
    ; checkString "javascript via colon entity dropped"
        ("<a>x</a>", d "<a href=\"javascript&#58;alert(1)\">x</a>")
    ; checkString "data: href dropped"
        ("<a>x</a>", d "<a href=\"data:text/html,evil\">x</a>")
    ; checkString "mailto kept"
        ("<a href=\"mailto:a@b.com\">mail</a>", d "<a href=\"mailto:a@b.com\">mail</a>")
    ; checkString "https + title kept, source order"
        ("<a href=\"https://x.com\" title=\"t\">link</a>",
         d "<a href=\"https://x.com\" title=\"t\">link</a>")
    ; checkString "relative url kept"
        ("<a href=\"/page\">p</a>", d "<a href=\"/page\">p</a>")
    ; checkString "fragment url kept"
        ("<a href=\"#top\">p</a>", d "<a href=\"#top\">p</a>") )

  fun suiteAttrs () =
    ( section "attribute stripping"
    ; checkString "onclick stripped, child kept"
        ("<p>hi <b>bold</b></p>", d "<p onclick=\"evil()\">hi <b>bold</b></p>")
    ; checkString "on* case-insensitive, multiple"
        ("<a href=\"http://x\">k</a>",
         d "<a href=\"http://x\" onmouseover=\"e\" ONCLICK=\"e\">k</a>")
    ; checkString "uppercase tag + attr normalised"
        ("<a href=\"http://x\">k</a>", d "<A HREF=\"http://x\">k</A>")
    ; checkString "disallowed attr dropped (href on p)"
        ("<p>hi</p>", d "<p href=\"http://x\">hi</p>")
    ; checkString "img onerror stripped, src kept (custom policy)"
        ("<img src=\"x\">", Sanitize.sanitize imgPolicy "<img src=x onerror=alert(1)>")
    ; checkString "img js src dropped, alt kept (custom policy)"
        ("<img alt=\"a\">",
         Sanitize.sanitize imgPolicy "<img src=\"javascript:alert(1)\" alt=\"a\">") )

  fun suiteTags () =
    ( section "tag drop / unwrap / remove"
    ; checkString "script removed entirely"
        ("", d "<script>alert(1)</script>")
    ; checkString "script removed with surrounding text"
        ("<p>hithere</p>", d "<p>hi<script>alert(1)</script>there</p>")
    ; checkString "style removed with content"
        ("<p>hi</p>", d "<p><style>x{color:red}</style>hi</p>")
    ; checkString "iframe unwrapped, text kept"
        ("text", d "<iframe src=\"evil\">text</iframe>")
    ; checkString "disallowed wrapper unwraps, keeps allowed child"
        ("<div><p>keep</p></div>", d "<div><iframe><p>keep</p></iframe></div>")
    ; checkString "svg onload payload removed"
        ("", d "<svg onload=alert(1)>")
    ; checkString "img payload (not allowed) vanishes by default"
        ("", d "<img src=x onerror=\"alert(document.cookie)\">")
    ; checkString "nested allowed tags preserved"
        ("<p>a <strong>b <em>c</em></strong> d</p>",
         d "<p>a <strong>b <em>c</em></strong> d</p>") )

  fun suiteText () =
    ( section "text / entity escaping"
    ; checkString "ampersand/lt/gt round-trip"
        ("<p>a &amp; b &lt; c &gt; d</p>", d "<p>a &amp; b &lt; c &gt; d</p>")
    ; checkString "quotes escaped on output"
        ("<p>say &quot;hi&quot; &amp; &#x27;bye&#x27;</p>",
         d "<p>say \"hi\" & 'bye'</p>")
    ; checkString "stray < treated as text"
        ("<p>1 &lt; 2</p>", d "<p>1 < 2</p>")
    ; checkString "comment removed"
        ("<p>ab</p>", d "<p>a<!-- secret -->b</p>")
    ; checkString "raw markup in disallowed attr cannot escape"
        ("<a>x</a>", d "<a href=\"data:text/html,<script>alert(1)</script>\">x</a>") )

  fun suiteTolerant () =
    ( section "tolerant parsing"
    ; checkString "unclosed tag auto-closed"
        ("<b>bold</b>", d "<b>bold")
    ; checkString "stray close tag ignored"
        ("<p>hi</p>", d "<p>hi</div></p>")
    ; checkString "doctype dropped"
        ("<p>hi</p>", d "<!DOCTYPE html><p>hi</p>")
    ; checkInt "parse yields one root node" (1, List.length (Sanitize.parse "<p>hi</p>")) )

  fun suiteApi () =
    ( section "api equivalences"
    ; checkString "sanitizeDefault = sanitize defaultPolicy"
        (Sanitize.sanitize Sanitize.defaultPolicy "<p onclick=x>hi</p>",
         Sanitize.sanitizeDefault "<p onclick=x>hi</p>")
    ; checkString "sanitizeWith = sanitize"
        (Sanitize.sanitize Sanitize.defaultPolicy "<a href=\"http://x\">k</a>",
         Sanitize.sanitizeWith Sanitize.defaultPolicy "<a href=\"http://x\">k</a>") )

  (* UTF-8 written out as decimal escapes *)
  val fffd = "\239\191\189"

  fun suiteReferences () =
    ( section "character references"
    ; checkString "decimal, hex, no semicolon"
        ("\226\128\148 \195\169 \195\169 \240\159\152\128",
         d "&#8212; &#233; &#xE9 &#X1f600;")
    ; checkString "zero, surrogate, too large give U+FFFD"
        (fffd ^ fffd ^ fffd ^ fffd, d "&#0;&#xD800;&#xDFFF;&#x110000;")
    ; checkString "code points beside those do not"
        ("\237\159\191\238\128\128\244\143\191\191", d "&#xD7FF;&#xE000;&#x10FFFF;")
    ; checkString "huge numbers do not overflow"
        (fffd ^ fffd ^ fffd ^ fffd,
         d "&#x80000000;&#99999999999999999999;&#x7FFFFFFF;&#xFFFFFFFFFFFFFFFFFFFFFFFF;")
    ; checkString "0x80-0x9F are Windows-1252"
        ("\226\130\172\226\128\153\194\129\197\184\194\160", d "&#128;&#146;&#129;&#x9F;&#xA0;")
    ; checkString "named"
        ("\194\169 2024 \226\128\148 x\194\160y", d "&copy; 2024 &mdash; x&nbsp;y")
    ; checkString "first, last, longest and two-character names"
        ("\195\134\226\128\140\226\136\179\226\137\130\204\184",
         d "&AElig;&zwnj;&CounterClockwiseContourIntegral;&nesim;")
    ; checkString "old names work without a semicolon, longest first"
        ("\194\169 \194\172it; \226\136\137 &amp;mdash x", d "&copy &notit; &notin; &mdash x")
    ; checkString "not references"
        ("&amp; &amp;; &amp;# &amp;#x; &amp;nosuch; a&amp;b", d "& &; &# &#x; &nosuch; a&b")
    ; checkString "decoded once"
        ("&amp;copy; &amp;#65;", d "&amp;copy; &amp;#65;")
    ; checkString "query strings in attributes are left alone"
        ("<a href=\"/?a=1&amp;copy=2&amp;copyx&amp;b\" title=\"\194\169 \194\169\">k</a>",
         d "<a href=\"/?a=1&copy=2&copyx&b\" title=\"&copy; &copy\">k</a>")
    ; checkString "schemes hidden by references are dropped"
        ("<a>1</a><a>2</a><a>3</a>",
         d ("<a href=\"javascript&colon;x\">1</a><a href=\"java&Tab;script:x\">2</a>" ^
            "<a href=\"java&#115script:x\">3</a>")) )

  fun only (tag, attrs) : Sanitize.policy =
    { allowedTags = [tag], allowedAttrs = [(tag, attrs)], allowUrlSchemes = ["https"] }

  fun suiteMoreUrls () =
    let
      fun attr (tag, name) value =
        Sanitize.sanitize (only (tag, [name])) ("<" ^ tag ^ " " ^ name ^ "=\"" ^ value ^ "\">")
      fun dropped (tag, name) =
        checkString (name ^ ": bad scheme dropped, https kept")
          ("<" ^ tag ^ "></" ^ tag ^ "><" ^ tag ^ " " ^ name ^ "=\"https://x/y\"></" ^ tag ^ ">",
           attr (tag, name) "javascript:alert(1)" ^ attr (tag, name) "https://x/y")
      fun srcset (name, value, keep) =
        checkString ("srcset: " ^ name)
          (if keep then "<img srcset=\"" ^ value ^ "\">" else "<img>", attr ("img", "srcset") value)
    in
      section "more URL attributes";
      List.app dropped
        [ ("object", "data"), ("a", "ping"), ("html", "manifest"), ("object", "codebase")
        , ("object", "archive"), ("object", "classid"), ("object", "usemap")
        , ("head", "profile"), ("menuitem", "icon"), ("a", "lowsrc"), ("a", "dynsrc") ];
      checkString "ping: every URL is checked"
        ("<a></a>", attr ("a", "ping") "https://x javascript:y");
      checkString "archive: every URL is checked"
        ("<object></object>", attr ("object", "archive") "https://x,javascript:y");
      srcset ("all good", "https://x/a 1x, /b.png 2x", true);
      srcset ("first bad", "javascript:a 1x, https://x/b 2x", false);
      srcset ("last bad", "https://x/a 1x, javascript:b 2x", false);
      srcset ("bad after a URL that ends in a comma", "https://x/a, javascript:b", false);
      srcset ("bad after brackets", "https://x/a f(1,2) 1x,javascript:b", false);
      srcset ("comma inside a URL", "https://x/a,b:c 1x", true);
      srcset ("empty", "", true);
      List.app dropped
        [ ("set", "to"), ("animate", "from"), ("animate", "by"), ("animate", "values") ];
      checkString "values: every value is checked"
        ("<animate></animate><animate values=\"0;/a;1\"></animate>",
         attr ("animate", "values") "https://x;java&#10;script:y" ^ attr ("animate", "values") "0;/a;1");
      checkString "text in an iframe is escaped"
        ("<iframe>&lt;img onerror=x&gt;</iframe>",
         Sanitize.sanitize (only ("iframe", [])) "<iframe>&lt;img onerror=x></iframe>");
      checkString "text in an xmp is escaped, elements are kept"
        ("<xmp>&lt;b&gt;<xmp></xmp></xmp>",
         Sanitize.sanitize (only ("xmp", [])) "<xmp>&lt;b><xmp></xmp></xmp>");
      checkString "srcdoc is always dropped"
        ("<iframe></iframe>", attr ("iframe", "srcdoc") "<script>alert(1)</script>")
    end

  fun suiteTokenizer () =
    ( section "script ends, comments, repeated attributes"
    ; checkString "a longer name does not end a script" ("", d "<script>a</scriptx>b</script>")
    ; checkString "a longer name does not end a style" ("c", d "<style>a</style-x>b</style>c")
    ; checkString "space and slash end the name" ("bd", d "<script>a</script >b<script>c</SCRIPT/>d")
    ; checkString "script never closed" ("a", d "a<script>b</script")
    ; checkString "<script/> still has content" ("b", d "<script/>alert(1)</script>b")
    ; checkString "<?...> is a comment" ("<p>x</p>", d "<?xml version=\"1.0\"?><p>x</p>")
    ; checkString "<!--> is a comment" ("abc", d "a<!-->b<!-- x -->c")
    ; checkString "<!---> is a comment" ("abc", d "a<!--->b<!-- x -->c")
    ; checkString "<!----> is a comment" ("ab", d "a<!---->b")
    ; checkString "--!> ends a comment" ("ab", d "a<!-- x --!>b")
    ; checkString "-> and --x> do not" ("ab", d "a<!-- x -> --x> --->b")
    ; checkString "comment never closed" ("a", d "a<!-- x --")
    ; checkString "the ignored newline after <pre> does not come back"
        ("<pre>x</pre><pre>\n\nx</pre>", d "<pre>\nx</pre><pre>\n\nx</pre>")
    ; checkString "first of a repeated attribute is kept"
        ("<p id=\"a\" title=\"t\">x</p>", d "<p id=a ID=b title=t id=c>x</p>")
    ; checkString "a bad first attribute does not give way to the second"
        ("<a>x</a>", d "<a href=\"javascript:x\" href=\"https://x\">x</a>")
    ; checkInt "attribute order is kept, names as written"
        (1, case Sanitize.parse "<p z=1 A=2 m=3 a=4 Z=5>" of
                [Html.Element { attrs = [("z","1"),("A","2"),("m","3")], ... }] => 1
              | _ => 0) )

  fun run () =
    ( reset ()
    ; suiteUrls ()
    ; suiteAttrs ()
    ; suiteTags ()
    ; suiteText ()
    ; suiteTolerant ()
    ; suiteApi ()
    ; suiteReferences ()
    ; suiteMoreUrls ()
    ; suiteTokenizer ()
    ; Harness.run () )
end
