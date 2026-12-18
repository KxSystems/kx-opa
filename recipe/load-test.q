/ recipe/load-test.q -- the load test for the installed conda packages q-kx-opa and q-kx-opa-auth. It needs q
/ (KDB-X) and a licence. Run it in a fresh environment holding only the packages under test and what the
/ solver pulled in (q-kx-log, q-kx-printf), with QPATH at that environment's module root alone, and Go's async
/ preemption off, as for every q process that loads kx.opa:
/ .
/     QPATH=<env>/lib/q/mod GODEBUG=asyncpreemptoff=1 q recipe/load-test.q -q -auth present
/ .
/ -auth says which install it is, and is required:
/   present  q-kx-opa-auth is installed (it brings q-kx-opa): kx.opa.auth must load from the package too.
/   absent   q-kx-opa alone: kx.opa.auth must NOT be on the module path, since q-kx-opa doesn't ship it.
/ kx.opa.core must load, initialise and decide either way.
/ This script never sets .Q.m.SP, so it finds kx.opa only where the packages installed it. It prints one
/ "ok <name>" or "FAIL <name> - <why>" line per check, then exits 0 if every check passed and 1 otherwise.
/ The policy is written here, to a temporary directory, so the test needs nothing beyond the packages. A
/ module that loads but can't evaluate fails it, as does a decision that comes out the wrong way.
/ .
/ NB avoid lone-'/' lines in q source -- they start a block comment to EOF.

.t.pkg.failed:0b;
.t.pkg.check:{[name;f]
  e:@[{[g] g[]; `ok}; f; {x}];
  if[not `ok~e; .t.pkg.failed::1b];
  -1 $[`ok~e; "ok ",string name; "FAIL ",(string name)," - ",$[10h=type e; e; -3!e]]; };

-1 "QPATH=",getenv`QPATH;

.t.pkg.auth:first (.Q.opt .z.x)`auth;
if[not any .t.pkg.auth~/:("present";"absent");
  -1 "FAIL usage - pass -auth present (q-kx-opa-auth installed) or -auth absent (q-kx-opa alone)";
  exit 1];
-1 "auth=",.t.pkg.auth;

.t.pkg.check[`kxOpaCoreLoadsFromQPATH; {[]
  .kx.opa.core::use`kx.opa.core;
  if[not all `init`health`decide in key .kx.opa.core; '"kx.opa.core's export is incomplete"];
  }];

/ Where kx.opa.auth would be, under each QPATH entry.
.t.pkg.authFiles:{hsym `$x,"/kx/opa/auth/init.q"} each ":" vs getenv`QPATH;

$[.t.pkg.auth~"present";
  .t.pkg.check[`kxOpaAuthLoadsFromQPATH; {[]
    .kx.opa.auth::use`kx.opa.auth;
    if[not all `policy`explain`apply`onDecision in key .kx.opa.auth; '"kx.opa.auth's export is incomplete"];
    }];
  .t.pkg.check[`kxOpaAuthIsNotInstalled; {[]
    if[any {not ()~key x} each .t.pkg.authFiles; '"kx/opa/auth/init.q is on QPATH, but q-kx-opa alone must not ship it"];
    if[`loaded~@[{use x; `loaded}; `kx.opa.auth; {`failed}]; '"use`kx.opa.auth loaded, with q-kx-opa alone installed"];
    }]];

/ A one-rule policy: alice is allowed, anyone else is not.
dir:first system "mktemp -d \"${TMPDIR:-/tmp}/kx-opa-load-test.XXXXXX\"";
(`$":",dir,"/policy.rego") 0: (
  "package kx.loadtest";
  "default allow := false";
  "allow if input.user == \"alice\"");
Q:"data.kx.loadtest.allow";

.t.pkg.check[`theNativeEngineInitialises; {[]
  r:.kx.opa.core.init `bundlePaths`queries!(enlist dir; enlist Q);
  if[not r`ok; 'r`error];
  if[not .kx.opa.core.health[]`initialized; '"init answered ok, but health says the engine isn't initialised"];
  }];

.t.pkg.check[`aKnownAllowIsAllowed; {[]
  r:.kx.opa.core.decide[Q; enlist[`user]!enlist`alice];
  if[not r`ok; 'r`error];
  if[not r`allow; '"alice was denied"];
  }];

.t.pkg.check[`aKnownDenyIsDenied; {[]
  r:.kx.opa.core.decide[Q; enlist[`user]!enlist`mallory];
  if[not r`ok; 'r`error];
  if[r`allow; '"mallory was allowed"];
  }];

system "rm -rf \"",dir,"\"";
-1 "done";
exit `int$.t.pkg.failed
