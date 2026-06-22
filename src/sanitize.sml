(* sanitize.sml -- allowlist HTML sanitizer over the sml-html AST.

   Pipeline:  untrusted string
                -> tokenize  (tolerant, never raises)
                -> build     (stack-based tree with auto-closing)
                -> filter    (policy: drop/unwrap tags, strip attrs/urls)
                -> Html.render  (escapes text + attribute values)

   Everything is pure and deterministic; child/attribute order follows source
   order, so output is byte-identical across MLton and Poly/ML. *)

structure Sanitize :> SANITIZE =
struct
  open Html

  type policy =
    { allowedTags     : string list
    , allowedAttrs    : (string * string list) list
    , allowUrlSchemes : string list }

  fun lower s = String.map Char.toLower s

  fun member (x, xs) = List.exists (fn y => y = x) xs

  (* ---- HTML5 void elements (never have children) ---------------------- *)
  fun isVoid tag =
    case tag of
        "area" => true | "base" => true | "br" => true | "col" => true
      | "embed" => true | "hr" => true | "img" => true | "input" => true
      | "link" => true | "meta" => true | "param" => true | "source" => true
      | "track" => true | "wbr" => true | _ => false

  (* Elements whose content is raw text and must be removed wholesale. *)
  fun isRawDrop tag = (tag = "script") orelse (tag = "style")

  (* ---- entity decoding ------------------------------------------------ *)
  (* Decode the common named + numeric character references so the canonical
     in-memory text holds real characters; Html.render re-escapes on output.
     Decoding numerics matters for security too (e.g. javascript&#58;...). *)
  fun decodeEntities s =
    let
      val n = size s
      fun named "amp"  = SOME #"&"
        | named "lt"   = SOME #"<"
        | named "gt"   = SOME #">"
        | named "quot" = SOME #"\""
        | named "apos" = SOME #"'"
        | named "nbsp" = SOME #" "
        | named _      = NONE

      fun hexVal c =
        if Char.isDigit c then SOME (Char.ord c - Char.ord #"0")
        else
          let val l = Char.toLower c
          in if l >= #"a" andalso l <= #"f"
             then SOME (10 + (Char.ord l - Char.ord #"a")) else NONE
          end

      fun digitsDec (r, i, acc) =
        if i >= size r then SOME acc
        else if Char.isDigit (String.sub (r, i))
        then digitsDec (r, i+1, acc*10 + (Char.ord (String.sub (r,i)) - Char.ord #"0"))
        else NONE
      fun digitsHex (r, i, acc) =
        if i >= size r then SOME acc
        else case hexVal (String.sub (r, i)) of
                 NONE => NONE
               | SOME v => digitsHex (r, i+1, acc*16 + v)

      fun parseNum body =
        (* body is the text between '&' and ';' starting with '#' *)
        let val rest = String.extract (body, 1, NONE)  (* drop '#' *)
        in
          if rest = "" then NONE
          else if String.sub (rest,0) = #"x" orelse String.sub (rest,0) = #"X"
          then if size rest < 2 then NONE
               else digitsHex (String.extract (rest,1,NONE), 0, 0)
          else digitsDec (rest, 0, 0)
        end

      (* find ';' within a small window after position j (the '&' is at j) *)
      fun findSemi j =
        let
          val limit = Int.min (n, j + 12)
          fun go k = if k >= limit then NONE
                     else if String.sub (s, k) = #";" then SOME k
                     else go (k+1)
        in go (j+1) end

      fun loop (i, acc) =
        if i >= n then String.concat (List.rev acc)
        else if String.sub (s, i) = #"&" then
          (case findSemi i of
               NONE => loop (i+1, "&" :: acc)
             | SOME semi =>
                 let
                   val body = String.substring (s, i+1, semi - (i+1))
                   val decoded =
                     if body = "" then NONE
                     else if String.sub (body, 0) = #"#"
                     then (case parseNum body of
                               SOME code => if code >= 0 andalso code <= 255
                                            then SOME (String.str (Char.chr code))
                                            else NONE
                             | NONE => NONE)
                     else (case named body of
                               SOME c => SOME (String.str c)
                             | NONE => NONE)
                 in
                   case decoded of
                       SOME str => loop (semi+1, str :: acc)
                     | NONE => loop (i+1, "&" :: acc)
                 end)
        else loop (i+1, String.str (String.sub (s, i)) :: acc)
    in
      loop (0, [])
    end

  (* ---- tokenizer ------------------------------------------------------ *)
  datatype tok =
      TText  of string
    | TOpen  of string * (string * string) list * bool   (* tag, attrs, selfClose *)
    | TClose of string

  fun isNameStart c = Char.isAlpha c
  fun isNameChar  c = Char.isAlphaNum c orelse c = #"-" orelse c = #":" orelse c = #"_"
  fun isWs c = c = #" " orelse c = #"\t" orelse c = #"\n" orelse c = #"\r" orelse c = #"\f"

  fun tokenize s =
    let
      val n = size s
      fun at i = String.sub (s, i)

      fun skipWs i = if i < n andalso isWs (at i) then skipWs (i+1) else i

      (* read a tag/attr name; returns (name, nextIndex) *)
      fun readName i =
        let
          fun go j = if j < n andalso isNameChar (at j) then go (j+1) else j
          val j = go i
        in (String.substring (s, i, j-i), j) end

      (* read an attribute value; returns (value, nextIndex) *)
      fun readValue i =
        if i >= n then ("", i)
        else if at i = #"\"" then
          let fun go j = if j < n andalso at j <> #"\"" then go (j+1) else j
              val j = go (i+1)
          in (String.substring (s, i+1, j-(i+1)), if j < n then j+1 else j) end
        else if at i = #"'" then
          let fun go j = if j < n andalso at j <> #"'" then go (j+1) else j
              val j = go (i+1)
          in (String.substring (s, i+1, j-(i+1)), if j < n then j+1 else j) end
        else
          let fun go j = if j < n andalso not (isWs (at j)) andalso at j <> #">" then go (j+1) else j
              val j = go i
          in (String.substring (s, i, j-i), j) end

      (* parse attributes until '>' or '/>'; returns (attrs, selfClose, nextIndex)
         nextIndex points just past '>' *)
      fun readAttrs (i, acc) =
        let val i = skipWs i in
          if i >= n then (List.rev acc, false, i)
          else if at i = #">" then (List.rev acc, false, i+1)
          else if at i = #"/" then
            (if i+1 < n andalso at (i+1) = #">" then (List.rev acc, true, i+2)
             else readAttrs (i+1, acc))  (* stray slash *)
          else
            let
              val (name, i2) = readName i
            in
              if name = "" then readAttrs (i+1, acc)  (* skip a stray char *)
              else
                let val j = skipWs i2 in
                  if j < n andalso at j = #"=" then
                    let
                      val k = skipWs (j+1)
                      val (value, i3) = readValue k
                    in readAttrs (i3, (name, decodeEntities value) :: acc) end
                  else
                    readAttrs (i2, (name, "") :: acc)  (* boolean attribute *)
                end
            end
        end

      (* skip raw-text element content (script/style) up to matching close. *)
      fun skipRaw (tag, i) =
        let
          val close = "</" ^ tag
          val cl = size close
          fun matchAt j =
            j + cl <= n
            andalso lower (String.substring (s, j, cl)) = close
          fun go j =
            if j >= n then n
            else if at j = #"<" andalso matchAt j then
              (* advance past the close tag's '>' *)
              let fun toGt k = if k < n andalso at k <> #">" then toGt (k+1)
                               else if k < n then k+1 else k
              in toGt (j+cl) end
            else go (j+1)
        in go i end

      fun loop (i, acc) =
        if i >= n then List.rev acc
        else if at i = #"<" then
          if i+1 < n andalso at (i+1) = #"!" then
            (* comment or declaration *)
            if i+3 < n andalso at (i+2) = #"-" andalso at (i+3) = #"-" then
              let
                fun toEnd j =
                  if j+2 < n then
                    (if at j = #"-" andalso at (j+1) = #"-" andalso at (j+2) = #">"
                     then j+3 else toEnd (j+1))
                  else n
              in loop (toEnd (i+4), acc) end
            else
              let fun toGt j = if j < n andalso at j <> #">" then toGt (j+1)
                               else if j < n then j+1 else j
              in loop (toGt (i+2), acc) end
          else if i+1 < n andalso at (i+1) = #"/" then
            (* close tag *)
            let
              val (name, j) = readName (i+2)
              fun toGt k = if k < n andalso at k <> #">" then toGt (k+1)
                           else if k < n then k+1 else k
            in
              if name = "" then loop (i+1, TText "<" :: acc)
              else loop (toGt j, TClose (lower name) :: acc)
            end
          else if i+1 < n andalso isNameStart (at (i+1)) then
            (* open tag *)
            let
              val (rawName, j) = readName (i+1)
              val name = lower rawName
              val (attrs, selfClose, k) = readAttrs (j, [])
            in
              if isRawDrop name then
                (* drop the element AND its content entirely *)
                (if selfClose then loop (k, acc)
                 else loop (skipRaw (name, k), acc))
              else
                loop (k, TOpen (name, attrs, selfClose) :: acc)
            end
          else
            (* a stray '<' that is not a tag: literal text *)
            loop (i+1, TText "<" :: acc)
        else
          (* text run up to next '<' *)
          let
            fun go j = if j < n andalso at j <> #"<" then go (j+1) else j
            val j = go i
            val raw = String.substring (s, i, j-i)
          in loop (j, TText (decodeEntities raw) :: acc) end
    in
      loop (0, [])
    end

  (* ---- tree building (stack with auto-closing) ------------------------ *)
  type frame = { tag : string, attrs : (string * string) list, kids : node list }

  fun foldInto (f : frame, p : frame) : frame =
    let val nd = Element { tag = #tag f, attrs = #attrs f, children = List.rev (#kids f) }
    in { tag = #tag p, attrs = #attrs p, kids = nd :: #kids p } end

  fun addKid (nd, stack) =
    case stack of
        (top : frame) :: rest =>
          ({ tag = #tag top, attrs = #attrs top, kids = nd :: #kids top } : frame) :: rest
      | [] => []

  fun closeTag (tagL, stack) =
    let
      fun go st =
        case st of
            f :: rest =>
              (case rest of
                   [] => NONE     (* f is the sentinel: no matching open *)
                 | p :: ps =>
                     let val merged = foldInto (f, p) :: ps
                     in if #tag f = tagL then SOME merged else go merged end)
          | [] => NONE
    in
      case go stack of SOME st => st | NONE => stack  (* stray close: ignore *)
    end

  fun build toks =
    let
      val root : frame = { tag = "", attrs = [], kids = [] }
      fun step (tok, stack) =
        case tok of
            TText txt =>
              if txt = "" then stack else addKid (Text txt, stack)
          | TOpen (tag, attrs, selfClose) =>
              if selfClose orelse isVoid tag then
                addKid (Element { tag = tag, attrs = attrs, children = [] }, stack)
              else
                ({ tag = tag, attrs = attrs, kids = [] } : frame) :: stack
          | TClose tag => closeTag (tag, stack)
      val stack = List.foldl step [root] toks
      fun finish st =
        case st of
            [r] => List.rev (#kids r)
          | f :: p :: ps => finish (foldInto (f, p) :: ps)
          | [] => []
    in finish stack end

  fun parse s = build (tokenize s)

  (* ---- URL scheme checking ------------------------------------------- *)
  fun isUrlAttr name =
    member (name, ["href","src","action","formaction","poster","cite",
                   "background","longdesc","xlink:href"])

  (* The scheme of a URL, lowercased, if it has one before any /, ?, #. Control
     and whitespace characters are stripped first (obfuscation defence). *)
  fun urlScheme url =
    let
      val cleaned =
        String.translate (fn c => if Char.ord c <= 32 then "" else String.str c) url
      val m = size cleaned
      fun scan i =
        if i >= m then NONE
        else
          let val c = String.sub (cleaned, i) in
            if c = #":" then SOME (lower (String.substring (cleaned, 0, i)))
            else if c = #"/" orelse c = #"?" orelse c = #"#" then NONE
            else scan (i+1)
          end
    in scan 0 end

  fun urlPermitted (schemes, url) =
    case urlScheme url of
        NONE => true                      (* relative URL: safe *)
      | SOME sc => member (sc, schemes)

  (* ---- policy filtering ----------------------------------------------- *)
  fun allowedAttrNames (policy : policy, tag) =
    let
      val per = case List.find (fn (t,_) => t = tag) (#allowedAttrs policy) of
                    SOME (_, names) => names | NONE => []
      val glob = case List.find (fn (t,_) => t = "*") (#allowedAttrs policy) of
                     SOME (_, names) => names | NONE => []
    in per @ glob end

  fun keepAttr (policy, tag) (name, value) =
    let val nm = lower name in
      if String.isPrefix "on" nm then NONE           (* event handler *)
      else if not (member (nm, allowedAttrNames (policy, tag))) then NONE
      else if isUrlAttr nm andalso not (urlPermitted (#allowUrlSchemes policy, value))
      then NONE
      else SOME (nm, value)
    end

  fun filterAttrs (policy, tag, attrs) =
    List.mapPartial (keepAttr (policy, tag)) attrs

  (* Sanitize a node into a node list (disallowed tags expand to their kids). *)
  fun scrub policy node =
    case node of
        Text s => [Text s]
      | Raw s => [Text s]                              (* never trust raw input *)
      | Element { tag, attrs, children } =>
          let
            val tagL = lower tag
            val kids = List.concat (List.map (scrub policy) children)
          in
            if isRawDrop tagL then []                  (* script/style: gone *)
            else if member (tagL, #allowedTags policy) then
              [ Element { tag = tagL
                        , attrs = filterAttrs (policy, tagL, attrs)
                        , children = kids } ]
            else kids                                  (* unwrap: keep content *)
          end

  fun sanitize policy s =
    Html.renderList (List.concat (List.map (scrub policy) (parse s)))

  val sanitizeWith = sanitize

  val defaultPolicy =
    { allowedTags =
        [ "p","a","b","i","em","strong","u","s","ul","ol","li","code","pre"
        , "blockquote","br","hr","h1","h2","h3","h4","h5","h6","span","div" ]
    , allowedAttrs =
        [ ("a",   ["href","title","name"])
        , ("*",   ["class","id","title"]) ]
    , allowUrlSchemes = ["http","https","mailto"] }

  fun sanitizeDefault s = sanitize defaultPolicy s
end
