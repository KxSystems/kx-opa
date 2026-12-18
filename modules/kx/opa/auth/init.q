/ kx.opa.auth -- the policy provider for kx.auth's authorization seam.
/ .
/ One installable rank-4 function. `.kx.auth.setPolicy .kx.opa.auth.policy[cfg]` and a host's
/ scope/authorize/entitled calls are answered by kx.rbac for capability and by a Rego pack, through
/ kx.opa.core, for the narrowing. This module owns exactly four things:
/   - the mapping between the seam's vocabulary (resources + declared ctx axes) and OPA's input and
/     decision envelopes;
/   - the delegation to kx.rbac (capability and the control-plane exemption);
/   - the final seam audit record; and
/   - the appliers, so a caller can declare and apply a narrowing in one place.
/ .
/ It is deliberately thin and uses NO private state of kx.opa.core: every evaluation goes through
/ the wrapper's public verbs (`decide`, `toJSON`/`fromJSON` via `fromJSON`), so either module can be
/ versioned without the other noticing. The dependency runs ONE WAY -- kx.opa.core never names this
/ module.
/ .
/ THE HOST NAMES THIS MODULE; THIS FILE DOES NOT -- same shape as kx.opa.core itself:
/ .
/   .kx.opa.auth:use`kx.opa.auth   the shipped idiom -- SAFE, and what a REMOTE caller resolves
/   a:use`kx.opa.auth              any alias; a.policy[cfg] is the same function
/ .
/ On the `use` route the file keeps no \d, so its verbs AND its priv.* state live in the private
/ context the framework hands it (`.m.kx.0opa.0auth`) and `export` at the end is what `use` returns.
/ `kx.opa.core` and `kx.opa.auth` are PEERS: each binds its own key of whatever dict the host names
/ (`.kx.opa.core`, `.kx.opa.auth`), so assigning one never replaces the other's key, in either load
/ order. That was NOT always true -- before both modules were split under `kx.opa.*` as siblings,
/ the wrapper bound directly as `.kx.opa` and this module's `.kx.opa.auth` was a CHILD KEY of that
/ same dict; `.kx.opa:use\`kx.opa\`` run after `.kx.opa.auth:use\`kx.opa.auth\`` would silently
/ replace the whole `.kx.opa` dict and drop `auth` with it. Peer naming retired that footgun
/ structurally: there is no shared dict left for either module to replace wholesale.
/ .
/ A flat load is also supported, for a host that wants the dotted names at a fixed root:
/   \l modules/kx/opa/auth/init.q  -> the names land at .kx.opa.auth.*, priv.* included
/ because the guard below steps into .kx.opa.auth only when this file is read into the ROOT context.
/ .
/ Dependencies: kx.opa.core (always, at load time, resolved with `use` and never through a host
/ alias); kx.rbac (only when cfg`capability is `rbac, resolved by name at decision time, so a `none
/ host need not have it); kx.auth (the installer, never called from here -- this module answers, it
/ does not enforce).
/ .
/ NB avoid lone-'/' lines in q source -- they start a block comment to EOF.

/ The ONE context decision, and the only place a namespace name is written. See kx.opa.core's init.q.
if[`.~system"d"; system"d .kx.opa.auth"];

/ ---------- kx.opa.core: the wrapper's PUBLIC surface, and nothing else ----------
/ `use` is an ordinary function and is legal inside a module (unlike 2:), and the framework reuses an
/ already-loaded module rather than re-loading it, so this cannot disturb an engine the host has
/ already init'd. Resolved with `use` and NOT off a host global, so the alias the host chose --
/ `.kx.opa.core`, `o`, or nothing at all -- is none of this module's business. The .kx.opa.core.export
/ fallback is for the flat route only: a suite that \l-loaded kx.opa.core with no module path to
/ resolve it from.
priv.opaOf:{[]
  d:@[{[] use`kx.opa.core};
    ::;
    {[e] @[value; `.kx.opa.core.export;
      {[e2] '"kx.opa.auth: kx.opa.core is not available -- neither use`kx.opa.core nor .kx.opa.core.export resolved"}]} ];
  if[not 99h=type d; '"kx.opa.auth: use`kx.opa.core did not return an export dict"];
  if[not all `decide`query`fromJSON`log in key d;
    '"kx.opa.auth: the kx.opa.core export dict is missing decide/query/fromJSON/log -- ABI/module mismatch"];
  d };
priv.opa:priv.opaOf[];

/ Logging goes through kx.opa.core's one kx.log instance (its `log` export), so both modules write one
/ line format and a host sets the level and sinks in one place. The message is the format's only
/ argument -- never the format itself -- because kx.log's formatter interprets `%` (see core/init.q).
priv.log:priv.opa`log;
priv.LOG:`info`warn`error!{[lvl;msg] priv.log[lvl] ("kx.opa.auth: %s"; msg);}@/:`info`warn`error;

/ ---------- kx.rbac: capability and the control-plane exemption ----------
/ Resolved BY NAME, at decision time, and only for cfg`capability=`rbac: a host with no kx.rbac runs
/ capability=`none and must never be made to load it. The host is required to have assigned the
/ module to .kx.rbac, exactly as kx.rbac itself requires of .kx.auth for its admin gate.
priv.rbacCheck:{[]
  f:@[value; `.kx.rbac.check; {[e] (::)}];
  if[not (type f) within 100 112h;
    '"kx.opa.auth: capability=`rbac needs kx.rbac loaded and assigned to .kx.rbac (.kx.rbac:use`kx.rbac)"];
  f };

/ The three exact control-plane triples. An action name on its own is NOT a control-plane request:
/ `admin`db.trades must still reach the pack after capability, while `admin`kx.rbac is delegated
/ verbatim so this policy can never be the reason the remote repair path is unavailable.
priv.CONTROL:`assert`admin`eval!`kx.identity`kx.rbac`kx.q;
priv.isControlPlane:{[a;rs]
  $[a in key priv.CONTROL; (enlist priv.CONTROL a)~rs; 0b]};

/ Segment-wise, never a string prefix: `kxstore.x is NOT under the reserved root.
priv.isKx:{[r] `kx=first `$"." vs string r};

/ The one empty-dict flavour this module constructs or compares against; `()!() signals 'length when
/ concatenated and 'type when index-assigned, and kx.auth normalises to this one.
priv.EMPTY:(`symbol$())!();

/ ---------- the answer shape ----------
/ The rich internal answer. `policy`'s function returns the seam's three keys; `explain` returns all
/ five, which is the only difference between them.
priv.answer:{[allowed;o;reason;reasons;needs]
  `allowed`obligations`reason`reasons`needs!(allowed;o;reason;reasons;needs) };
priv.refuse:{[reason] priv.answer[0b; priv.EMPTY; reason; enlist reason; ()]};

/ Protected apply that reports rather than signals: -> (1b;result) or (0b;error). Multi-argument
/ protected apply is .[f;args;h], never @[f;args;h].
priv.try:{[f;args] .[{[g;as] (1b; .[g;as])}; (f;args); {[e] (0b;e)}]};

/ ---------- config ----------
priv.DEFAULTS:`pack`capability`vocab`resourceMap`denyOnError!(`; `rbac; `syms`from`to; (::); 1b);

/ The default resourceMap: split the dotted resource path. `db.US_COMP.TRD ->
/ {"id":"db.US_COMP.TRD","kind":"db","path":["US_COMP","TRD"]}. A pack with a richer resource model
/ passes its own map as cfg`resourceMap -- policy/explain/onDecision/apply is the whole public
/ surface, so a resource model belongs to the pack and its host, not here.
priv.dottedResource:{[r] s:`$"." vs string r; `id`kind`path!(r; first s; 1_s)};

priv.normCfg:{[cfg]
  if[not 99h=type cfg;
    '"kx.opa.auth.policy: cfg must be a dictionary, e.g. `pack`capability`vocab!(`kx.example;`rbac;`syms`from`to)"];
  if[98h=type value cfg; '"kx.opa.auth.policy: cfg must be a dictionary, not a keyed table"];
  unknown:(key cfg) except key priv.DEFAULTS;
  if[count unknown;
    '"kx.opa.auth.policy: unknown cfg key(s) ",(" " sv string unknown),
      " -- the keys are ",(" " sv string key priv.DEFAULTS)];
  c:priv.DEFAULTS,cfg;
  pk:c`pack;
  if[10h=abs type pk; pk:`$pk];
  if[not -11h=type pk; '"kx.opa.auth.policy: cfg`pack must be a symbol or a string, e.g. `kx.example"];
  if[null pk;
    '"kx.opa.auth.policy: cfg`pack is required -- the Rego package whose `decision` rule answers"];
  if[not (c`capability) in `rbac`none;
    '"kx.opa.auth.policy: cfg`capability must be `rbac (ask kx.rbac first) or `none (Rego decides capability too)"];
  v:(),c`vocab;
  if[not 11h=type v; '"kx.opa.auth.policy: cfg`vocab must be a symbol vector, e.g. `syms`from`to"];
  if[`resources in v;
    '"kx.opa.auth.policy: `resources is always declared implicitly and may not appear in cfg`vocab"];
  rm:c`resourceMap;
  if[not ((::)~rm) or (type rm) within 100 112h;
    '"kx.opa.auth.policy: cfg`resourceMap must be a function of one resource symbol"];
  if[(::)~rm; rm:priv.dottedResource];
  if[not -1h=type c`denyOnError; '"kx.opa.auth.policy: cfg`denyOnError must be a boolean atom"];
  `pack`query`capability`vocab`resourceMap`denyOnError!
    (pk; "data.",(string pk),".decision"; c`capability; v; rm; c`denyOnError) };

/ ---------- the q types an obligation may carry (keyed by the DECLARED value) ----------
/ Exact type equality on the return path: it parses by the type the CALLER declared, never by what
/ the JSON looks like. kx.opa.core owns the parse (fromJSON); this table only names the type.
priv.TYPENAME:(1h;6h;7h;9h;10h;11h;12h;14h;98h;99h)!
  `boolean`int`long`float`char`symbol`timestamp`date`table`dict;

priv.declaredType:{[k;v]
  t:abs type v;
  if[not t in key priv.TYPENAME;
    '"the caller declared `",(string k),"` as ",(-3!type v),
      ", which has no JSON mapping -- this policy can only narrow ",(" " sv string value priv.TYPENAME)];
  priv.TYPENAME t };

/ ---------- the decision envelope the pack must answer ----------
/ Validated BEFORE anything is parsed, so a malformed answer is a named refusal and never a bare 'type
/ from somewhere inside the parse.
priv.envelope:{[v]
  if[not 99h=type v;
    '"the pack's `decision` answered ",(-3!type v),
      " where a {allow, obligations, needs, reasons} object was expected"];
  if[98h=type value v; '"the pack's `decision` answered a table where an object was expected"];
  if[not `allow in key v; '"the pack's `decision` object carries no `allow` field"];
  if[not -1h=type v`allow; '"the pack's `allow` must be a JSON boolean, not ",-3!v`allow];
  v };

priv.objOf:{[v;k]
  if[not k in key v; :priv.EMPTY];
  d:v k;
  if[(::)~d; :priv.EMPTY];
  if[not 99h=type d; '"the pack's `",(string k),"` must be a JSON object, not ",-3!d];
  if[98h=type value d; '"the pack's `",(string k),"` must be an object, not an array of objects"];
  if[0=count d; :priv.EMPTY];
  if[not 11h=type key d; '"the pack's `",(string k),"` has non-string keys"];
  d };

/ .j.k renders a JSON array as a general list and a lone JSON string as a char vector, so a
/ one-element array and a bare string must not be conflated.
priv.strsOf:{[v;k]
  if[not k in key v; :()];
  x:v k;
  if[(::)~x; :()];
  x:$[10h=type x; enlist x; (),x];
  if[not all 10h=type each x; '"the pack's `",(string k),"` must be an array of strings"];
  x };

/ ---------- narrowing one axis ----------
/ Parse by declared type, then make a pack bug incapable of widening.
/ Did the parse keep what the pack sent? A lossy parse is a type mismatch the pack made, never a value to
/ narrow with: 1.5 on a long axis rounds to 2, an unparseable timestamp parses to a NULL (which the clip
/ below would then replace with the declared bound), and a full timestamp parses to a date. The empty string
/ is the documented null round trip (docs/core/reference.md) and passes.
/ A timestamp has several valid ISO spellings (with or without fractional digits), so for it a null from a
/ non-empty string is the test. A date has ONE documented spelling, YYYY-MM-DD, and q's date parse is lenient
/ (a full timestamp string parses to a date), so a date must re-encode to exactly what the pack sent.
priv.isoDate1:{[d] $[null d; ""; [s:string d; s[4 7]:"-"; s]]};
priv.lossless:{[t;parsed;jv]
  $[t in `long`int;
      .[{all x=y}; (parsed;jv); {[e] 0b}];
    t=`timestamp;
      $[0>type parsed;
        (not null parsed) or (10h=type jv) and 0=count jv;
        all (not null parsed) or 0=count each jv];
    t=`date;
      $[0>type parsed; jv~priv.isoDate1 parsed; jv~priv.isoDate1 each parsed];
    1b] };

priv.narrow:{[k;declared;jv]
  t:priv.declaredType[k;declared];
  parsed:priv.opa[`fromJSON][t; jv];
  / The pack answers what the caller declared: the same type AND the same shape, or this is a named type
  / mismatch (docs/auth/reference.md, guarantee 2). Parsing by the declared type turns a bare string for a
  / declared symbol list into a symbol ATOM, and neither safety net below applies to a shape that does not
  / match, so it would pass through; the seam's own equality check is the second line, not the first.
  if[(type parsed)<>type declared;
    '"type mismatch on `",(string k),": the caller declared type ",(string type declared),", the pack answered type ",string type parsed];
  if[not priv.lossless[t;parsed;jv];
    '"type mismatch on `",(string k),": the pack's value ",(-3!jv)," does not parse as ",string t];
  / A LIST axis is intersected with the declared value, which is checkable without knowing what the
  / axis means. Order follows the pack's answer; the empty result is kept, because an empty narrowing
  / is "allowed, nothing" and not "no constraint".
  if[(0<type declared) and 0<type parsed; parsed:parsed inter declared];
  / The ordered-ATOM analogue, for the two window axes this module's vocabulary owns. kx.auth leaves
  / ordered atoms to the policy (it cannot know which direction narrows); this module IS the policy, so
  / `from may only move later and `to only earlier. Narrowing `from past `to is still allowed -- that
  / is how "entitled to none of this window" is expressed, and the applier then yields nothing.
  / A null bound is an OPEN bound: `0Np&x` is `0Np`, so an open declared `to took nothing from the pack,
  / and an open `to from the pack must leave the declared one alone. (`from is safe: null is the minimum.)
  if[(0>type declared) and (0>type parsed) and t in `timestamp`date`long`int`float;
    parsed:$[`from~k; declared|parsed;
             `to~k; $[null declared; parsed; null parsed; declared; declared&parsed];
             parsed] ];
  parsed };

/ Parse the whole obligation object. Signals a named reason; priv.decide5 turns that into a refusal.
priv.parseObl:{[cfg;ctx;packRs;v]
  ob:priv.objOf[v;`obligations];
  o:priv.EMPTY;
  res:(::);
  ks:key ob;
  i:0;
  while[i<count ks;
    k:ks i;
    $[`resources~k;
      res:priv.narrow[`resources; packRs; ob k];
      [ / An axis the caller did not declare is exactly what `needs` is for: the pack must ASK for the
        / declaration rather than narrow what the caller has no way to apply. Fail closed and name it.
        if[not k in key ctx;
          '"the pack narrowed `",(string k),
            "`, which the caller did not declare -- a pack wanting that narrowing must answer `needs`"];
        if[not k in cfg`vocab;
          '"the pack narrowed `",(string k),"`, which is not in this policy's vocabulary (",
            (" " sv string cfg`vocab),") -- a declared axis outside the vocabulary is passed to Rego, never narrowed"];
        / Grow a MIXED-TYPE dict this way. `o,:` and `o[`k]:` both amend a value list that has gone
        / uniformly typed, and signal 'type as soon as a second axis has a different type.
        o:o,(enlist k)!enlist priv.narrow[k; ctx k; ob k] ] ];
    i+:1];
  `o`resources!(o;res) };

/ ---------- the subject ----------
/ Promoted fields only. Raw `claims` are char vectors kept for audit and never symbolised, precisely so
/ high-cardinality values like `jti` never intern -- sending them to the engine would undo that, and
/ nothing in a pack may decide on them.
priv.SUBJECTDROP:`claims;
priv.subject:{[p] $[99h=type p; (p) _ priv.SUBJECTDROP; priv.EMPTY]};
priv.normCtx:{[ctx] $[(::)~ctx; priv.EMPTY; $[(99h=type ctx) and 0=count ctx; priv.EMPTY; ctx]]};

/ ---------- the algorithm ----------
/ Answers, never enforces: kx.auth's decideRequest re-checks everything here against what the caller
/ declared and raises the refusal. Returns the rich five-key answer; priv.seam trims it to three.
priv.decide5:{[cfg;p;a;rs;ctx]
  rs:(),rs;
  ctx:priv.normCtx ctx;
  if[0=count rs; :priv.refuse "kx.opa.auth: no resource was requested"];
  cap:cfg`capability;

  / --- step 1: the control-plane exemption, by DELEGATION rather than by special-casing ------------
  / A narrowing engine that answered `admin on `kx.rbac from entitlement data that knows nothing about
  / it would deny the remote repair path. No obligations here on purpose: the two assert gates and the
  / admin gate cannot apply one, so a partial answer is a refusal, not a subset.
  if[cap=`rbac;
    if[priv.isControlPlane[a;rs] or all priv.isKx each rs;
      okv:(priv.rbacCheck[])[p;a;] each rs;
      :$[all okv;
         priv.answer[1b; priv.EMPTY; ""; enlist "kx.rbac: granted"; ()];
         priv.refuse "kx.rbac: no ",(string a)," grant on ",(" " sv string rs where not okv)] ] ];

  / --- step 2: capability, per resource -----------------------------------------------------------
  surv:rs;
  if[cap=`rbac;
    okv:(priv.rbacCheck[])[p;a;] each rs;
    if[not any okv;
      :priv.refuse "kx.rbac: no ",(string a)," grant on ",(" " sv string rs)];
    surv:rs where okv ];
  / Under `rbac a pack never sees a `kx.* resource. One reaching here means a host put its own resource
  / under the reserved root with a non-control-plane verb: kx.rbac has already decided it, so carry it as
  / capability-only and show the engine the rest. Under `none there is no kx.rbac to have decided it: the
  / pack decides capability too (docs/auth/reference.md "Modes"), so a kx.* resource goes to it like any other
  / and nothing is granted on the authority of a module that is not loaded.
  kxs:$[cap=`rbac; surv where priv.isKx each surv; 0#surv];
  packRs:surv except kxs;

  if[0=count packRs;
    :$[(count surv)<count rs;
       priv.answer[1b; (enlist `resources)!enlist surv; ""; enlist "kx.rbac: granted"; ()];
       priv.answer[1b; priv.EMPTY; ""; enlist "kx.rbac: granted"; ()] ] ];

  / --- step 3: ONE decide, with the whole request as one input ------------------------------------
  / The declared ctx goes across whole: cfg`vocab says what may be NARROWED, not what the pack may
  / read. Encoding is kx.opa.core's toJSON, applied by decide itself -- one mapping, not two.
  input:`subject`action`resources`ctx`env!(
    priv.subject p;
    a;
    (cfg`resourceMap) each packRs;
    ctx;
    (enlist `now)!enlist .z.p);
  r:priv.opa[`decide][cfg`query; input];

  / --- step 4: ok=0b is an ENGINE error, never a deny --------------------------------------------
  if[not r`ok;
    if[not cfg`denyOnError; '"kx.opa.auth: ",r`error];
    :priv.refuse "kx.opa.core engine error: ",r`error];

  / --- step 5: the envelope, then the obligations ------------------------------------------------
  e:priv.try[priv.envelope; enlist r`value];
  if[not e 0; :priv.refuse "kx.opa.auth: ",e 1];
  val:e 1;
  / `reasons` and `needs` are part of the envelope too: a malformed one is a named refusal, never a bare
  / signal out of the policy function (docs/auth/reference.md, guarantee 6).
  rn:priv.try[{[v] (priv.strsOf[v;`reasons]; priv.strsOf[v;`needs])}; enlist val];
  if[not rn 0; :priv.refuse "kx.opa.auth: ",rn 1];
  reasons:rn[1;0];
  needs:rn[1;1];
  txt:"; " sv reasons;
  if[not val`allow;
    :priv.answer[0b; priv.EMPTY; $[count txt; txt; "the policy pack refused"]; reasons; needs] ];
  / `needs` is how a pack says "I would clip `from, but you did not declare `from". The seam would
  / reject that as an undeclared axis (a host bug); this turns it into the named refusal the seam
  / prefers, and keeps "declare more context" monotone -- it can only ever unlock a narrowing.
  nd:needs where not (`$needs) in key ctx;
  if[count nd;
    :priv.answer[0b; priv.EMPTY;
      "declare ",(" " sv nd)," to receive a narrowing"; reasons; needs] ];
  po:priv.try[priv.parseObl; (cfg;ctx;packRs;val)];
  if[not po 0; :priv.refuse "kx.opa.auth: ",po 1];
  o:po[1]`o;
  pres:po[1]`resources;

  / The two resource narrowings -- kx.rbac's survivors and the pack's subset -- meet by INTERSECTION,
  / never union, and the result keeps the caller's declared order so it is visibly a subset of `rs`.
  final:$[(::)~pres; surv; rs where rs in kxs,pres];
  if[0=count final;
    :priv.answer[0b; priv.EMPTY; "no resource survived the narrowing"; reasons; needs] ];
  / Only a STRICT subset is an obligation: an unnarrowed request must carry none at all, or `authorize`
  / would be handed something it cannot apply.
  if[(count final)<count rs; o:o,(enlist `resources)!enlist final];

  / --- step 6 ------------------------------------------------------------------------------------
  priv.answer[1b; o; txt; reasons; needs] };

priv.seam:{[cfg;p;a;rs;ctx] `allowed`obligations`reason#priv.run5[cfg;p;a;rs;ctx]};

/ ---------- the public surface ----------
/ The config the last policy[] call built, for explain[]. Nothing here is a contract.
priv.cfg:(::);

/ policy[cfg] -> the rank-4 function .kx.auth.setPolicy installs. A projection of the 5-argument
/ lambda with cfg bound: kx.auth's rankOf reads a projection's unbound arguments, so this is rank 4.
/ cfg is validated HERE, at install time, so a bad key is a startup error and not a first-decision one.
policy:{[cfg]
  if[not @[{priv.mainOk::1b; 1b}; ::; {[e] 0b}];
    '"kx.opa.auth.policy: main thread only (a q secondary thread cannot assign globals)"];
  c:priv.normCfg cfg;
  priv.cfg::c;
  priv.seam[c;;;;] };

/ explain[principal;action;resources;ctx] -- the same decision against the same installed config, plus
/ the pack's `reasons` and its raw `needs`. NEVER raises: it reports, so a CLI or an operator can see
/ why, and so `denyOnError=0b` cannot turn an inspection into a signal.
explain:{[p;a;rs;ctx]
  if[(::)~priv.cfg;
    :priv.answer[0b; priv.EMPTY;
      "kx.opa.auth.explain: no policy has been built -- call .kx.opa.auth.policy[cfg] first";
      enlist "no policy built"; ()] ];
  e:priv.try[priv.run5; (priv.cfg;p;a;rs;ctx)];
  $[e 0; e 1; priv.answer[0b; priv.EMPTY; "kx.opa.auth.explain: ",e 1; enlist e 1; ()]] };

/ ---------- audit ----------
/ kx.opa.core's own onDecision hook (modules/kx/opa/core/init.q priv.emit) only sees what the
/ WRAPPER knows: `query`, `input`, `ok`/`allow`/`value`/`error`, `data_version`, `latency_us`. It
/ cannot name which pack answered, and it must not split `input`'s `subject` into
/ `sub`/`agent_id`/`spawn_chain`/... for the caller -- doing either would need seam vocabulary the
/ wrapper may not assume. This module DOES know both: `priv.cfg`pack` names the installed pack, and
/ `input.subject` IS the promoted principal `priv.subject` built at decision time. So
/ `.kx.opa.auth.onDecision[fn]` installs a tap on kx.opa.core. During a seam call the tap captures the
/ raw engine record instead of publishing it; after ALL capability, envelope, needs, type and
/ intersection checks, priv.run5 emits exactly one authoritative record from the final answer. A
/ direct core decision is still widened and published immediately, which preserves the input/output
/ audit join without pretending that a non-seam decision passed seam validation.

priv.hook:(::);
priv.mainOk:0b;
priv.inSeam:0b;
priv.coreRec:(::);

priv.needLocal:{[what]
  if[0<>.z.w; '"kx.opa.auth.",what,": local-only (.z.w must be 0)"] };

/ Pull one field off a dict that may be absent, empty, or (::) -- the shape priv.subject/priv.EMPTY
/ leave an unpopulated axis in.
priv.field:{[d;k;dflt]
  if[not 99h=type d; :dflt];
  $[k in key d; d k; dflt] };

/ `data.<pack>.decision` is the only structural fact a query STRING carries about which pack answered;
/ strip the `data.` prefix and the `.decision` suffix to recover it. Falls back to the currently
/ installed `priv.cfg`pack` when the query does not have that shape (a host driving kx.opa.query/decide
/ directly against some other rule) -- authoritative when it agrees, a best-effort label when it does
/ not, never a signal: an audit enrichment must not be the reason a decision is not recorded.
priv.packOf:{[q]
  if[(10h=type q) and (0<count q ss "data.") and (0<count q ss ".decision");
    r:@[{[qq] `$-9_5_qq}; q; {[e] `}];
    if[not null r; :r] ];
  $[(::)~priv.cfg; `; priv.cfg`pack] };

/ Widen ONE raw kx.opa.core onDecision record to the seam's audit shape. `value` is the pack's raw
/ `decision` document when ok=1b -- `obligations`/`reasons` come off THAT, verbatim, never re-derived;
/ a refusal that never reached the engine (ok=0b, or the control-plane/capability shortcuts that never
/ call kx.opa.decide at all) carries none of them, which is honest: the pack was never asked.
/ kx.opa.core audits query and partial too, with `verb` naming which and `allow` (::): such
/ a record is widened with the same subject/action/ctx fields, `allowed` (::) -- no allow decision was
/ made -- and no obligations or reasons, since its value is not a pack's `decision` document.
priv.widen:{[rec]
  inp:rec`input;
  subj:priv.field[inp;`subject;priv.EMPTY];
  verb:priv.field[rec;`verb;`decide];
  val:$[`decide~verb; priv.field[rec;`value;priv.EMPTY]; priv.EMPTY];
  `ts`sub`groups`tenant`agent_id`parent_id`spawn_chain`action`resources`ctx`allowed`obligations`reasons`pack`data_version`latency_us`verb!(
    rec`ts;
    priv.field[subj;`sub;`];
    priv.field[subj;`groups;`symbol$()];
    priv.field[subj;`tenant;`];
    priv.field[subj;`agent_id;`];
    priv.field[subj;`parent_id;`];
    priv.field[subj;`spawn_chain;()];
    priv.field[inp;`action;`];
    priv.field[inp;`resources;()];
    priv.field[inp;`ctx;priv.EMPTY];
    rec`allow;
    priv.field[val;`obligations;priv.EMPTY];
    priv.field[val;`reasons;()];
    priv.packOf rec`query;
    rec`data_version;
    rec`latency_us;
    verb) };

priv.emit:{[rec]
  if[(::)~priv.hook; :(::)];
  / .[f;args;h], not @[f;x;h]: for a non-function f, 3-argument @ is AMEND, not a trap.
  .[{[f;x] f x}; (priv.hook;rec); {[e] priv.LOG[`error] "onDecision callback raised: ",e}];
  (::) };

/ The core tap has two roles. A seam call captures its engine metadata for priv.run5; a direct core
/ call is not a seam decision, so it keeps the historical widened-raw behaviour used by output-side
/ policy checks.
/ Only a decide record is a seam call's engine metadata; anything else core audits mid-seam (a query
/ or partial a host's code makes while the seam call is in flight) is published as it comes.
/ Trapped whole: the tap runs inside kx.opa.core's own emission and must never be what fails it.
priv.coreTap:{[rec]
  @[{[rec] $[priv.inSeam and `decide~priv.field[rec;`verb;`decide];
      priv.coreRec::rec;
      priv.emit priv.widen rec]};
    rec;
    {[e] priv.LOG[`error] "onDecision tap failed: ",e}];
  (::) };

priv.finalRec:{[cfg;p;a;rs;ctx;ans;t0;raw]
  subj:priv.subject p;
  used:not (::)~raw;
  `ts`sub`groups`tenant`agent_id`parent_id`spawn_chain`action`resources`ctx`allowed`obligations`reasons`pack`data_version`latency_us`verb!(
    .z.p;
    priv.field[subj;`sub;`];
    priv.field[subj;`groups;`symbol$()];
    priv.field[subj;`tenant;`];
    priv.field[subj;`agent_id;`];
    priv.field[subj;`parent_id;`];
    priv.field[subj;`spawn_chain;()];
    a;
    (),rs;
    priv.normCtx ctx;
    ans`allowed;
    ans`obligations;
    / A refusal that carries `needs` is the refusal kx.auth receives ("declare from to receive a
    / narrowing"), not the pack's own reasons, which are about something else. explain[] keeps the pack's.
    $[(not ans`allowed) and 0<count ans`needs; enlist ans`reason; ans`reasons];
    $[used; cfg`pack; `];
    $[used; raw`data_version; 0j];
    ("j"$(.z.p-t0))%1000f;
    `decide) };

priv.raise:{[msg] 'msg};

/ The sole audited seam runner. The unhooked path remains one identity comparison. On the hooked
/ path, protected apply guarantees the in-flight marker is cleared even when denyOnError=0b signals;
/ that signal is recorded as a final refusal and then preserved for the caller.
priv.run5:{[cfg;p;a;rs;ctx]
  if[(::)~priv.hook; :priv.decide5[cfg;p;a;rs;ctx]];
  / With a hook installed this module correlates the core record with the final one through shared state
  / (inSeam, coreRec). q refuses to assign that off the main thread, and two threads could not share it
  / without crossing their records, so a HOOKED seam call is main-thread only. Refuse here with
  / one clear message instead of a raw 'noupdate. Without a hook nothing is assigned here, and a seam call
  / runs on any thread as long as kx.rbac does not write its capability cache off the main thread.
  if[not @[{priv.mainOk::1b; 1b}; ::; {[e] 0b}];
    '"kx.opa.auth: with onDecision installed the seam provider is main-thread only (a q secondary thread cannot assign globals)"];
  t0:.z.p;
  priv.inSeam::1b;
  priv.coreRec::(::);
  e:priv.try[priv.decide5; (cfg;p;a;rs;ctx)];
  priv.inSeam::0b;
  raw:priv.coreRec;
  priv.coreRec::(::);
  if[not e 0;
    ans:priv.refuse e 1;
    priv.emit priv.finalRec[cfg;p;a;rs;ctx;ans;t0;raw];
    priv.raise[e 1]];
  ans:e 1;
  priv.emit priv.finalRec[cfg;p;a;rs;ctx;ans;t0;raw];
  ans };

/ onDecision[fn] / onDecision[(::)] -- the same public signature as kx.opa.core; it sees the final seam
/ decisions plus direct core decisions. Mutation is
/ local-only so a qIPC caller cannot redirect or silence the host's audit stream.
/ The hook is type-checked exactly as kx.opa.core checks its own: a function (100h-112h),
/ or a symbol naming one, resolved once here with `get`; anything else is refused at install, before
/ either module's state changes.
priv.hookFn:{[f]
  if[-11h=type f;
    g:@[get;f;{[e] 0Nh}];
    if[not (type g) within 100 112h;
      '"kx.opa.auth.onDecision: ",(-3!f)," does not name a function"];
    :g];
  if[not (type f) within 100 112h;
    '"kx.opa.auth.onDecision: the hook must be a function (or a symbol naming one), not ",-3!f];
  f };

onDecision:{[f]
  priv.needLocal"onDecision";
  if[not @[{priv.mainOk::1b; 1b}; ::; {[e] 0b}];
    '"kx.opa.auth.onDecision: main thread only (a q secondary thread cannot assign globals)"];
  if[not `onDecision in key priv.opa;
    '"kx.opa.auth.onDecision: kx.opa.core export dict is missing onDecision -- ABI/module mismatch"];
  $[(::)~f;
    [priv.hook::(::); priv.opa[`onDecision][(::)]];
    [g:priv.hookFn f; priv.hook::g; priv.opa[`onDecision][priv.coreTap]] ];
  (::) };

/ ---------- appliers ----------
/ Client-side, and shipped beside the vocabulary that produces them, because this is the code every
/ caller would otherwise write and get wrong. The three semantics, all of them load-bearing:
/   an ABSENT axis is unnarrowed;  an EMPTY `syms is "allowed, nothing" (zero rows);  from/to are clips.
/ `if[count o`syms; ...]` conflates the first two and passes every row -- the documented trap.
priv.needCol:{[what;t;col]
  if[not 98h=type t; '"kx.opa.auth.apply.",what,": expects a simple table"];
  if[not col in cols t;
    '"kx.opa.auth.apply.",what,": `",(string col),"` is not a column of the table (",
      (" " sv string cols t),")"] };
priv.needObl:{[what;o]
  if[not 99h=type o; '"kx.opa.auth.apply.",what,": the obligation set must be a dictionary"];
  if[98h=type value o; '"kx.opa.auth.apply.",what,": the obligation set must not be a keyed table"] };

/ applyList[axis;o;t;col] -- the general LIST-axis applier: keep the rows whose
/ `col` is in the narrowing on `axis`. A host with any list axis needs no new
/ applier. All three semantics are load-bearing: an ABSENT axis
/ is unnarrowed, an EMPTY narrowing is "allowed, nothing" (zero rows), and the
/ test is `in key o` and never `count o axis`, which would conflate the two.
priv.applyList:{[axis;o;t;col]
  what:string axis;
  priv.needObl[what;o];
  if[not axis in key o; :t];
  priv.needCol[what;t;col];
  t where (t col) in o axis };

/ The named projection for the list axis this module's own vocabulary defines.
priv.applySyms:priv.applyList[`syms;;;];

priv.applyWindow:{[o;t;col]
  priv.needObl["window";o];
  if[not any `from`to in key o; :t];
  priv.needCol["window";t;col];
  v:t col;
  b:(count t)#1b;
  / A null bound is an open bound (the declared window may be open-ended), not an empty window.
  / (nested, not `and`: q evaluates the right operand first, and `o`from` on a dict without that key is not an atom)
  if[`from in key o; if[not null o`from; b:b and v>=o`from]];
  if[`to in key o; if[not null o`to; b:b and v<=o`to]];
  t where b };

priv.applyAll:{[o;t;cs]
  c:(),cs;
  if[2<>count c; '"kx.opa.auth.apply.all: cols is (symColumn;timeColumn), e.g. `sym`time"];
  priv.applyWindow[o; priv.applySyms[o;t;c 0]; c 1] };

/ Exported as a nested dict, so .kx.opa.auth.apply.syms resolves directly: q's dotted-name
/ resolution reaches into a dictionary, whichever way the module was loaded.
/ APPEND new appliers: a consumer may key this dict positionally.
apply:`syms`window`all`list!(
  priv.applySyms; priv.applyWindow; priv.applyAll; priv.applyList);

/ APPEND new exports: aimeta-compiled consumers may key this dict positionally.
export:`policy`explain`apply`onDecision!(policy; explain; apply; onDecision);

/ Back to root, if and only if the guard at the top stepped us into .kx.opa.auth for a flat load.
/ Under `use` we are in the framework's private context, which is where `use` reads `export` from.
if[`.kx.opa.auth~system"d"; system"d ."];
