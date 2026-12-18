/ kx.opa.core -- q-side client for the in-process OPA native binding, ABI 1.0.0.
/ .
/ Rego queries, JSON, bundles and data documents. Nothing else: this module does not know what a
/ principal, a grant or an obligation is, and it may not name the seam modules -- that dependency
/ runs one way.
/ A tickerplant that wants "data.tp.may_subscribe" answered on .z.pw uses this and nothing more.
/ .
/ Loading. The native layer is the KDB-X binary module `kx.opa.native` (native/c/kxopa_mod.c ->
/ modules/kx/opa/native/init.<platform>.so, exporting the framework's kexport), pulled in below with
/ `use`. `use` is an ordinary function and is legal inside a module; `2:` is 'nyi unless every frame on
/ the call stack is a root-namespace name, so the native layer loads with no root bind and no runtime
/ library-path variable to set. `kx.opa.native` sits one level up from this file (modules/kx/opa/
/ native/, a sibling of core/ and auth/), not under core/ -- `use` resolves it by dotted name against
/ the module search path, never relative to this file's own location, so where this file lives makes
/ no difference.
/ .
/ THE HOST NAMES THIS MODULE; THIS FILE DOES NOT. On the shipped route the file keeps no \d of its
/ own: every name it defines -- the public verbs and the private priv.* state alike -- lives in the
/ private context the module framework hands it (`.m.kx.0opa.0core`), the `export` dict at the end is what
/ `use` returns, and the host binds it wherever it likes:
/ .
/   .kx.opa.core:use`kx.opa.core   the shipped idiom -- SAFE, and what a REMOTE caller resolves
/   o:use`kx.opa.core              any alias; o.decide[...] is the same function
/ .
/ `kx.opa.core` and `kx.opa.auth` are PEERS, not parent/child: each binds its own key of whatever
/ dict the host names (`.kx.opa.core`, `.kx.opa.auth`), and neither assignment ever replaces the
/ other's, in either load order. That is deliberate -- see auth/init.q's header for the footgun this
/ replaced.
/ .
/ A flat load is also supported: \l modules/kx/opa/core/init.q lands the names, priv.* included, at
/ .kx.opa.core.*, because the guard below steps into .kx.opa.core when, and only when, this file is
/ read into the ROOT context.
/ .
/ NB avoid lone-'/' lines in q source -- they start a block comment to EOF.

/ The ONE context decision, and the only place a namespace name is written. Under `use` the framework
/ has already put us in the module's private context and we stay there, module-local, so nothing the
/ host does to its own names can reach our state. Under a flat \l we are at root and would otherwise
/ define two dozen root globals, so step into .kx.opa.core instead. A `system"d"` takes effect for the
/ REST of the file, exactly like the \d it replaces.
if[`.~system"d"; system"d .kx.opa.core"];

/ ---------- helpers: logging ----------
/ Logging is the kx.log module, a hard dependency. ONE instance, made here at load and
/ exported as `log`, so the host controls it with kx.log's own API -- levels (`setlvl`
/ trace/debug/info/warn/error/fatal, default info), sinks (`add`/`remove` a handle per level; stdout
/ for trace..warn and stderr for error/fatal by default) and the line format (`setfmt`/`addfmt`).
/ kx.opa.auth logs through the same instance, so the two modules write one line format.
/ .
/ kx.log formats every message with kx.printf, which interprets `%` in the format string. A message
/ here carries user text -- a query, a data path, an error from the engine -- so priv.LOG never puts
/ the message IN the format: the format is the constant "kx.opa.core: %s" and the message is its one
/ argument, so `%` and `$` in a query or a path are written literally. The level functions only read
/ the instance's state, so they log from a q secondary thread too.
priv.log:@[{[x] (use`kx.log)[`createLog][]}; ::;
  {[e] '"kx.opa.core: needs the kx.log module (conda package q-kx-log) on the module path: ",e}];
priv.LOG:`info`warn`error!{[lvl;msg] priv.log[lvl] ("kx.opa.core: %s"; msg);}@/:`info`warn`error;

priv.denyOnError:not "false"~lower getenv`KX_OPA_DENY_ON_ERROR;

/ ---------- the q <-> JSON mapping (a contract) ----------
/ One table, two directions. `toJSON` walks a q value and normalises it to what .j.j must emit;
/ `fromJSON[type;value]` parses a .j.k result back using the DECLARED type, never a guess -- a caller
/ that enforces exact q type equality on obligations needs a returned `syms` to come back as symbols
/ and a returned `to` as a timestamp with its nanoseconds intact.
/ .
/ Timestamps are ISO-8601 with nanoseconds and an explicit Z. .j.j already emits the ISO shape but
/ without the Z, so the encoding is done here rather than left to .j.j's default.
priv.isoTs1:{[p] $[null p; ""; [s:string p; s[4 7]:"-"; s[10]:"T"; s,"Z"]]};
priv.isoTs:{[p] $[0>type p; priv.isoTs1 p; priv.isoTs1 each p]};
priv.isoDt1:{[d] $[null d; ""; [s:string d; s[4 7]:"-"; s]]};
priv.isoDt:{[d] $[0>type d; priv.isoDt1 d; priv.isoDt1 each d]};

priv.TYPES:flip `qtype`code`enc`dec`json!flip (
  (`symbol;    11h; {string x};      {`$x};                          "string / array of strings");
  (`timestamp; 12h; priv.isoTs;      {"P"$x};                        "ISO-8601 nanoseconds, UTC");
  (`date;      14h; priv.isoDt;      {"D"$x};                        "YYYY-MM-DD");
  (`long;       7h; {x};             {"j"$x};                        "number");
  (`int;        6h; {x};             {"i"$x};                        "number");
  (`float;      9h; {x};             {"f"$x};                        "number");
  (`boolean;    1h; {x};             {$[-1h=abs type x; x; 0<>x]};   "true / false");
  (`char;      10h; {x};             {x};                            "string (char vector)");
  (`dict;      99h; {x};             {x};                            "object");
  (`table;     98h; {x};             {x};                            "array of objects"));

/ Both directions are indexed off that one table: ENC by q type code (the encoder's leaf dispatch),
/ DEC by the declared type name (fromJSON's first argument). Nothing else knows the mapping.
priv.ENC:(priv.TYPES`code)!priv.TYPES`enc;
priv.DEC:(priv.TYPES`qtype)!priv.TYPES`dec;

/ Parse a JSON-decoded value as a declared q type: fromJSON[`timestamp;"2024-01-01T00:00:00.5Z"].
/ A JSON number reaches here as .j.k's float, so fromJSON[`long] is exact only up to 2^53:
/ the engine compares larger integers exactly, but a policy that must RETURN one exactly should
/ return it as a string.
fromJSON:{[t;v]
  if[not t in key priv.DEC;
    '"kx.opa.core.fromJSON: unknown type ",string[t]," (have: ",(" " sv string key priv.DEC),")"];
  priv.DEC[t] v };

/ Recursive encoder: dicts/tables/lists are walked, leaves go through priv.ENC (symbols -> strings,
/ timestamps/dates -> ISO, numbers and char vectors untouched). Vectorised where it matters -- a
/ 1,000-symbol ctx.syms is one `string`, not 1,000 calls.
priv.enc:{[x]
  t:type x;
  $[98h=t;   flip (key c)!priv.enc each value c:flip x;
    99h=t;   $[98h=type key x; priv.enc 0!x; (key x)!priv.enc each value x];
    0h=t;    priv.enc each x;
    (a:abs t) in key priv.ENC; priv.ENC[a] x;
    x] };

/ q value -> JSON text, through the section 4.3 mapping.
toJSON:{[x] .j.j priv.enc x};

/ The INBOUND nesting cap. decide/query/partial take their `input` from whoever calls them --
/ through kx.opa.auth that is a remote caller's declared ctx -- and the cost of encoding a value is not
/ linear in its size for every shape: a dict whose value is a one-row table, nested, roughly DOUBLES
/ both priv.enc's and q's own .j.j's cost per level (depth 14 ~4ms, depth 21 ~1s, from a ~300-byte
/ qIPC message). So the input's nesting depth is checked BEFORE it is encoded, by a walk that is
/ linear in depth (it indexes one element at a time rather than building sub-lists, which is what
/ triggers q's list-of-dicts -> table collapse and the doubling). Levels are JSON's: a dict (an
/ object) and a general list (an array) are one each, a table (an array of objects) two; atoms and
/ typed vectors are leaves. Deeper than priv.MAXDEPTH is an `input:` error, like any other ok=0b.
/ setData documents and cfg`data are local-only and not capped -- toJSON itself is not either.
priv.MAXDEPTH:16;
priv.DEEPMSG:"input: nested deeper than ",string[priv.MAXDEPTH]," levels (the kx.opa.core inbound limit on decide/query/partial input)";
priv.CONT:0 98 99h;
priv.deep:{[n;x]
  t:type x;
  if[not t in priv.CONT; :0b];
  if[n<1; :1b];
  if[98h=t; :priv.deepT[n;x]];
  m:n-1;
  if[99h=t;
    if[98h=type k:key x; :priv.deepT[n;k] or priv.deepT[n;value x]];  / a keyed table: one table
    if[not 0h=type v:value x; :priv.deep[m;v]];                        / typed values, or a table
    :priv.deepL[m;v]];
  priv.deepL[m;x] };
/ A table is an array of objects in JSON, so it takes two levels; its general columns' elements sit
/ below both. A column that is itself a table holds one object per row, one level down.
priv.deepT:{[n;x]
  if[n<2; :1b];
  m:n-2; c:value flip x; j:0;
  while[j<count c;
    tj:type cj:c j;
    if[0h=tj; if[priv.deepL[m;cj]; :1b]];
    if[tj in 98 99h; if[priv.deep[m+1;cj]; :1b]];
    j+:1];
  0b };
/ One general list's elements, one level down, by index: `l i` on a list of dicts would rebuild it
/ (and collapse it into a table), which is the very cost this walk exists to avoid.
priv.deepL:{[m;l]
  i:where (type each l) in priv.CONT; j:0;
  while[j<count i; if[priv.deep[m;l i j]; :1b]; j+:1];
  0b };
priv.tooDeep:{[x] priv.deep[priv.MAXDEPTH;x]};

priv.jparse:{[s] .j.k s};

/ ---------- the documented envelope shapes ----------
/ The native envelopes may omit optional keys (`value`, `error`, `prepared`, `data_roots` are
/ `omitempty` on the Go side, or were). The q surface is documented as FIXED dicts, so every verb
/ joins its envelope onto its template: the documented keys always come back, in the documented
/ order, filled with error:"", value:(::), prepared:(), data_roots:() when absent. Any key the native
/ layer adds beyond them is kept, after them.
priv.shLife:`ok`prepared`data_roots`data_version`error!(0b;();();0;"");
priv.shSet:`ok`version`error!(0b;0;"");
priv.shHealth:`ok`initialized`queries`prepared`data_roots`data_version`abi!(0b;0b;0;();();0;"");
priv.shDecide:`ok`allow`value`error!(0b;0b;::;"");
priv.shQuery:`ok`value`error`defined!(0b;::;"";0b);
priv.shPartial:`ok`partial`error!(0b;::;"");

/ query's `defined`: whether the rule produced a value at all, which a rule defined as JSON
/ null (value 0n) and a rule that did not fire (no value) differ on. The native envelope carries it;
/ an older native layer that does not is read by whether `value` came back, which cannot tell a null
/ from undefined but is right for every other value. Always 0b on ok=0b.
priv.qenv:{[raw]
  r:priv.shQuery,raw;
  d:$[not 1b~r`ok; 0b; `defined in key raw; 1b~raw`defined; `value in key raw];
  .[r;enlist`defined;:;d] };

/ .j.k renders every JSON number as a float. Counters the caller reasons about -- data_version, the
/ prepared-query count -- are made longs on the way out, so an audit record carries 7 and not 7f.
priv.longify:{[r;ks]
  {[r;k] $[k in key r; .[r;enlist k;:;"j"$r k]; r]}/[r; (),ks] };

/ ---------- native module: kx.opa.native ----------
/ Trapped so a missing/incompatible binary degrades to bound=0b with a loud log rather than making the
/ whole module unloadable; init[] then refuses. Nothing here compiles a policy or opens a socket.
priv.n:@[{[] use`kx.opa.native};
  ::;
  {[e] priv.LOG[`error] "kx.opa.native did not load (",e,") -- the module stays unbound"; ()!()} ];

priv.ABIWANT:"1.*";
priv.abi:"";
priv.bound:all `abi`init`reload`set_data`decide`query`partial`health in key priv.n;
if[priv.bound;
  priv.abi:priv.n.abi (::);
  if[not priv.abi like priv.ABIWANT;
    priv.LOG[`error] "native ABI ",priv.abi," is not ",priv.ABIWANT," -- refusing to bind";
    priv.bound:0b] ];
if[priv.bound; priv.LOG[`info] "bound kx.opa.native (abi ",priv.abi,")"];

/ ---------- audit hook ----------
/ Off by default: a -1 on the hot path costs the microsecond target. When off, decide pays exactly one
/ identity compare.
priv.hook:(::);
priv.dataVersion:0;

/ onDecision[fn] -- fn[record] per decision. onDecision[(::)] turns it off again. There is no sampling:
/ the emission path assigns no global, so it works on a q secondary thread too.
/ .
/ The hook must be a FUNCTION (type 100h-112h: a lambda, projection, composition, primitive or derived
/ function), or a SYMBOL naming one, which is resolved here, once, with `get` -- redefine the named
/ function afterwards and the hook keeps the old one until onDecision is called again. Anything else
/ is refused at install: q's 3-argument @[f;x;h] is protected apply only when f is a
/ function; for a string or a symbol it is AMEND, so a string hook used to throw an untrapped 'type
/ out of every decide -- and through allow, breaking its fail-closed contract.
priv.hookFn:{[f]
  if[-11h=type f;
    g:@[get;f;{[e] 0Nh}];
    if[not (type g) within 100 112h;
      '"kx.opa.core.onDecision: ",(-3!f)," does not name a function"];
    :g];
  if[not (type f) within 100 112h;
    '"kx.opa.core.onDecision: the hook must be a function (or a symbol naming one), not ",-3!f];
  f };

onDecision:{[f]
  priv.needLocal"onDecision";
  priv.needMain"onDecision";
  $[(::)~f;
    priv.hook::(::);
    [g:priv.hookFn f; priv.hook::g] ];
  $[(::)~priv.hook; priv.LOG[`info] "onDecision off"; priv.LOG[`info] "onDecision on"];
  (::) };

/ The per-decision record. Only the fields the wrapper can know: the seam provider (module kx.opa.auth)
/ captures this metadata and emits its own final principal/action/resources/obligations record.
/ Every decision verb is audited: decide (and allow, through it), query and partial. `verb`
/ names which; `allow` is the decision's allow for decide and (::) for query/partial, which make no
/ allow decision; `value` is decide's/query's value, or partial's residual. r is already normalised.
priv.emit:{[verb;query;input;r;dur]
  rec:`ts`query`input`ok`allow`value`error`data_version`latency_us`verb!(
    .z.p; query; input; r`ok;
    $[`decide~verb; r`allow; (::)];
    $[`partial~verb; r`partial; r`value];
    r`error;
    priv.dataVersion; dur%1000f; verb);
  .[{[f;x] f x}; (priv.hook;rec); {[e] priv.LOG[`error] "onDecision callback raised: ",e}];
  (::) };

/ The hooked path of every decision verb. Emission is trapped as a whole, so nothing the audit path
/ does -- the record, the sampler, the callback -- can reach the caller: decide still answers its
/ envelope and allow keeps its fail-closed contract.
priv.audited:{[verb;f;query;input]
  t0:.z.p;
  r:f[query;input];
  .[priv.emit; (verb;query;input;r;`long$.z.p-t0);
    {[e] priv.LOG[`error] "onDecision emission failed: ",e}];
  r };

/ ---------- lifecycle: init / reload / setData / health ----------
/ cfg keys: bundlePaths (list of strings), queries (list of strings), allowLazy (bool, optional),
/           data (dict of dotted path -> q document, optional; each key becomes a declared data root).
/ .
/ The cfg SHAPE is checked here, before anything reaches the native layer:
/ a cfg that is not a dict, a missing bundlePaths/queries key, a member of the wrong q type, or a
/ `data` that is not a path-keyed dict is a `config:` envelope -- never a raw 'type, and never an
/ empty query string prepared from a missing key (cfg`queries on an absent key is ,"" in q).
/ priv.goCfg answers (1b;json) or (0b;"config: ...").
priv.cfgStrs:{[x]
  t:type x;
  $[11h=t; 1b;                                / a symbol vector is accepted: .j.j writes it as strings
    0h<>t; 0b;                                / a lone string, an atom, a table: not a list of strings
    all 10h=type each x]};                    / () -- the empty list -- passes here
priv.cfgErr:{[m] (0b;"config: ",m)};
priv.goCfg:{[cfg]
  if[not 99h=type cfg;
    :priv.cfgErr "cfg must be a dict with keys `bundlePaths`queries (optionally `allowLazy`data), not ",-3!type cfg];
  if[not (11h=type key cfg) or 0=count cfg; :priv.cfgErr "cfg must be keyed by symbols"];
  if[not `bundlePaths in key cfg; :priv.cfgErr "cfg is missing `bundlePaths (a list of strings)"];
  if[not `queries in key cfg; :priv.cfgErr "cfg is missing `queries (a list of strings; () for none)"];
  if[not priv.cfgStrs bp:cfg`bundlePaths;
    :priv.cfgErr "`bundlePaths must be a list of strings (enlist one path), not ",-3!bp];
  if[not priv.cfgStrs qs:cfg`queries;
    :priv.cfgErr "`queries must be a list of strings (enlist one query), not ",-3!qs];
  lz:$[`allowLazy in key cfg; cfg`allowLazy; 0b];
  if[not -1h=type lz; :priv.cfgErr "`allowLazy must be a boolean atom, not ",-3!lz];
  d:$[`data in key cfg; cfg`data; ()!()];
  if[not 99h=type d; :priv.cfgErr "`data must be a dict of dotted path -> q document, not ",-3!d];
  if[count d;
    if[not (11h=type key d) or priv.cfgStrs key d;
      :priv.cfgErr "`data must be keyed by dotted paths (symbols or strings), not ",-3!key d];
    if[any priv.hasNul each key d;
      :priv.cfgErr "a `data key contains a NUL byte (refused: the native layer would truncate it there)"]];
  c:`bundle_paths`queries`allow_lazy!(bp;qs;lz);
  if[count d;
    c:c,(enlist`data)!enlist (priv.pathSym each (),key d)!priv.enc each (),value d];
  @[{(1b;.j.j x)}; c; {[e] priv.cfgErr "cfg would not encode as JSON: ",e}] };

/ A data path may be given as a symbol or a char vector; JSON object keys must be symbols.
priv.pathSym:{[p] $[10h=type p; `$p; -11h=type p; p; `$string p]};
priv.pathStr:{[p] $[10h=type p; p; string p]};

priv.needBound:{[what] if[not priv.bound; '"kx.opa.core.",what,": native module not bound (see the load-time log)"]};

/ The local-only gate. A remote caller who could build/replace the policy registry or entitlement
/ document could entitle themselves; local code can already install any policy it likes. Kept as its own predicate, callable
/ without a second process, rather than an inline `.z.w` test -- `.z.w` is q's own and is not
/ assignable ('domain), and a synchronous self-connection would deadlock a single-threaded q mid-script.
priv.callerIsRemote:{[] 0<>.z.w};
priv.needLocal:{[what]
  if[priv.callerIsRemote[]; '"kx.opa.core.",what,": local-only (.z.w must be 0)"]};

/ q refuses a global assignment on a secondary thread ('noupdate), and these verbs assign the module's
/ own state after they have changed the engine, so called from a thread they used to change the engine
/ and then signal. They are refused here, BEFORE the engine is touched. The probe is a
/ protected write of a flag: it succeeds on the main thread and signals on any other. decide, query,
/ allow, partial, health, toJSON and fromJSON assign nothing and run on any thread.
priv.mainOk:0b;
priv.onMain:{[] @[{priv.mainOk::1b; 1b}; ::; {[e] 0b}]};
priv.needMain:{[what]
  if[not priv.onMain[]; '"kx.opa.core.",what,": main thread only (a q secondary thread cannot assign globals)"]};

/ One init/reload envelope, normalised. A failed init/reload leaves the last-known-good engine -- and
/ its data -- in force, so its data_version is the version IN FORCE: the native layer's,
/ or the wrapper's own cached one when the native layer reports less (an older native layer answered
/ 0 on failure). A config: refusal the wrapper makes itself never reached the engine at all.
priv.lifeEnv:{[raw]
  r:priv.longify[priv.shLife,raw; `data_version];
  $[r`ok; r; .[r;enlist`data_version;:;priv.dataVersion|r`data_version]] };
priv.lifeRefuse:{[e] priv.lifeEnv `ok`error!(0b;e)};

/ Log lines are built from the NORMALISED envelope and can never signal (`"; " sv r`prepared`
/ on an absent key used to throw 'type AFTER the native init had already swapped the engine in).
priv.strs:{[l] $[0=count l; "(none)"; "; " sv {$[10h=type x; x; -3!x]} each l]};

priv.life:{[verb;nat;cfg]
  c:priv.goCfg cfg;
  r:$[not c 0; priv.lifeRefuse c 1; priv.lifeEnv priv.jparse nat c 1];
  if[r`ok; priv.dataVersion::r`data_version];
  $[r`ok;
    priv.LOG[`info] verb,": prepared ",priv.strs r`prepared;
    priv.LOG[`error] verb," failed: ",r`error];
  r };

init:{[cfg]
  priv.needBound"init";
  priv.needLocal"init";
  priv.needMain"init";
  priv.life["init"; priv.n.init; cfg] };

/ reload: re-load bundles, re-compile and re-prepare into a new registry; last-known-good on failure.
/ The policy refresh path -- externally driven; bundles are immutable at runtime. Local-only, for the
/ same reason setData is: a remote caller who could re-point bundlePaths could entitle themselves.
/ reload is a REFRESH: before a successful init there is nothing to refresh, and it is refused with
/ config: rather than silently initialising. The native layer refuses it too; asking health
/ first keeps the refusal independent of the native build.
reload:{[cfg]
  priv.needBound"reload";
  priv.needLocal"reload";
  priv.needMain"reload";
  if[not 1b~(priv.jparse priv.n.health (::))`initialized;
    r:priv.lifeRefuse "config: engine not initialized (reload before init -- call init first)";
    priv.LOG[`error] "reload failed: ",r`error;
    :r];
  priv.life["reload"; priv.n.reload; cfg] };

/ setData[path;doc] -- replace ONE data subtree; doc is any q value the q<->JSON mapping can encode.
/ LOCAL-ONLY (.z.w=0), and refused by the engine for a path outside the bundle manifests' declared
/ roots. Prepared queries read the store at eval time, so the next decide sees the new document with
/ no re-prepare. Every success bumps data_version, which health[] and the onDecision record report,
/ so an audit record names the data it was decided against.
/ .
/ The path is ONE string or ONE symbol. Anything else -- a list of strings, a symbol list, a mixed
/ list -- used to reach the native layer and signal out of the verb. The native call and
/ the document's encode now run under the same protected apply decide uses, so a wrong-typed argument
/ answers ok=0b with a call: error, and the store and data_version are untouched. The locality and
/ main-thread gates above still SIGNAL: those are refusals of the caller, not of the argument.
priv.setData0:{[path;doc]
  if[priv.hasNul path; :priv.shSet,`ok`error!(0b;priv.nulErr "the setData path")];
  .[{[p;d] priv.longify[priv.shSet,priv.jparse priv.n.set_data[priv.pathStr p; toJSON d]; `version]};
    (path;doc);
    {[e] priv.shSet,`ok`error!(0b;priv.callErr e)} ] };

setData:{[path;doc]
  priv.needBound"setData";
  priv.needLocal"setData";
  priv.needMain"setData";
  r:priv.setData0[path;doc];
  if[r`ok; priv.dataVersion::r`version];
  ps:$[-11h=type path; string path; priv.logStr path];
  $[r`ok;
    priv.LOG[`info] "setData ",ps," -> data_version ",string r`version;
    priv.LOG[`error] "setData ",ps," failed: ",r`error];
  r };

health:{[]
  if[not priv.bound; :priv.shHealth,`ok`initialized`abi`data_version!(1b;0b;"";0)];
  raw:priv.jparse priv.n.health (::);
  r:priv.longify[priv.shHealth,raw; `queries`data_version];
  / best-effort refresh of the cached version: a secondary thread cannot assign it, and does not need to
  if[`data_version in key raw; @[{priv.dataVersion::x; 1b}; r`data_version; {[e] 0b}]];
  r };

/ ---------- decide / query (request gate) ----------
/ decide[query;input] -> dict `ok`allow`value`error. ok=0b is an engine/eval/input error (NOT a deny);
/ allow is meaningful only when ok=1b. Every ok=0b error string starts with one of
/ config: prepare: eval: input: store: call: (the ABI 1.0 taxonomy -- see native/README.md).
/ .
/ The protected apply's handler keeps an `input:` signal as it is -- that is the nesting cap, raised
/ before anything is encoded -- and prefixes anything else with `call:`, the native call (or the
/ encoder) signalling on a wrong-typed K value.
priv.callErr:{[e] $[e like "input: *"; e; "call: ",e]};
/ .
/ A NUL byte is refused, not passed on. The native shim copies a q char vector into a
/ NUL-terminated C string, so a NUL would silently cut the argument there: a query would evaluate a
/ different rule, a setData path or cfg data key would replace a parent subtree. The q layer is the
/ guard. A NUL inside the JSON-encoded input or document is escaped by the encoder and is safe.
/ Only char vectors and atoms are checked: q itself ends a SYMBOL at a NUL when it is interned, so
/ `$"a\000b" is already `a before any verb sees it -- that truncation is the caller's, not ours.
priv.NUL:"\000";
priv.hasNul:{[x] $[10h=type x; priv.NUL in x; -10h=type x; priv.NUL=x; 0b]};
/ a string for a log line: a NUL would put a raw control byte into the log, so show it escaped
priv.logStr:{[x] $[(10h=type x) and not priv.hasNul x; x; -3!x]};
priv.nulErr:{[what] "input: ",what," contains a NUL byte (refused: the native layer would truncate it there)"};
priv.inJSON:{[i] if[priv.tooDeep i; 'priv.DEEPMSG]; toJSON i};

priv.decide0:{[query;input]
  .[{[q;i] priv.shDecide,priv.jparse priv.n.decide[q; priv.inJSON i]};
    (query;input);
    {[e] priv.shDecide,`ok`error!(0b;priv.callErr e)} ] };

decide:{[query;input]
  if[priv.hasNul query; :priv.shDecide,`ok`error!(0b;priv.nulErr "the query")];
  $[(::)~priv.hook; priv.decide0[query;input]; priv.audited[`decide;priv.decide0;query;input]] };

/ query[query;input] -> dict `ok`value`error`defined. Any Rego value: a set, a table of limits, a
/ residual document. No allow projection and no fail-closed contract -- a caller that needs those
/ calls decide. `defined` tells a rule that produced a value (a JSON null included -- value 0n) from
/ one that did not fire (value (::)).
priv.query0:{[query;input]
  .[{[q;i] priv.qenv priv.jparse priv.n.query[q; priv.inJSON i]};
    (query;input);
    {[e] priv.shQuery,`ok`error!(0b;priv.callErr e)} ] };

query:{[query;input]
  if[priv.hasNul query; :priv.shQuery,`ok`error!(0b;priv.nulErr "the query")];
  $[(::)~priv.hook; priv.query0[query;input]; priv.audited[`query;priv.query0;query;input]] };

/ allow[query;input] -> 1b/0b. On ok=0b it fails closed (deny + log) unless KX_OPA_DENY_ON_ERROR is
/ "false" (compared case-insensitively), in which case it SIGNALS -- it never answers 1b on an error.
/ The ok flag is not a deny: this is the only place the two are collapsed, deliberately.
allow:{[query;input]
  r:decide[query;input];
  $[r`ok; r`allow;
    [ priv.LOG[`error] "decide ",priv.logStr[query],": ",r`error;
      $[priv.denyOnError; 0b; '"kx.opa.core: ",r`error] ] ] };

/ ---------- partial (pushdown) ----------
/ partial[query;unknowns;input] -> dict `ok`partial`error. unknowns is a LIST of strings, e.g.
/ enlist "input.entry". On ok=1b, `partial is the inner OPA partial-evaluation residual: the caller's
/ own job is to turn that residual into whatever it needs -- a q filter, a SQL predicate, anything.
priv.partial0:{[query;unknowns;input]
  .[{[q;u;i] priv.shPartial,priv.jparse priv.n.partial[q; toJSON u; priv.inJSON i]};
    (query; (),unknowns; input);
    {[e] priv.shPartial,`ok`error!(0b;priv.callErr e)} ] };

partial:{[query;unknowns;input]
  if[priv.hasNul query; :priv.shPartial,`ok`error!(0b;priv.nulErr "the query")];
  $[(::)~priv.hook; priv.partial0[query;unknowns;input];
    priv.audited[`partial;priv.partial0[;unknowns;];query;input]] };

/ ---------- public surface (the module-framework export dict) ----------
/ APPEND new exports: aimeta-compiled consumers may key this dict positionally. (Removing `setlvl` moved
/ every export after `health` up one place; key by name.)
export:`init`reload`setData`health`decide`query`allow`partial`onDecision`toJSON`fromJSON`log!(
  init;reload;setData;health;decide;query;allow;partial;onDecision;toJSON;fromJSON;priv.log);

/ Back to root, if and only if the guard at the top stepped us into .kx.opa.core for a flat load.
/ Under `use` we are in the framework's own private context -- which is exactly where `use` (`{.
/ `/:mn[x],`export}`) reads `export` from -- and the framework restores the caller's context itself.
if[`.kx.opa.core~system"d"; system"d ."];
