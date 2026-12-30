# Web feedback
Stage feedback.patch on the privately managed web.mjs with SHA-256
9804dd783c9c5c118441f5ce83ddb6249d9a0800c04ac3d13682584afe44da0c.
Copy feedback.mjs beside it. Run node --check web.mjs and node web/feedback.test.mjs.
Keep the deployment inventory private. Prefer reason_code and display_error
when clients normalize error_code. isError remains true. For example, a client
may display INVALID_ARGUMENT for HTTP_404. Check the original reason_code,
source_error_code when supplied, and the attempt records before retrying.
The formatter accepts a structured error or a JSON error in the first text
block. A valid reason_code takes precedence over source_error_code and
error_code. A JSON mirror can be updated without dropping its annotations
or separate text and media blocks. Plain text alone is not an error code.

Pass only tool and arguments in a category call. Leave tool out to list the
category. When present, tool must be a string and arguments must be an
object. A misspelled top-level field is rejected before dispatch.

site_matches.top_matches contains zero-based indices into raw_body.results.
Hostname matching alone cannot authenticate a publisher.

One Search responses include destination_urls in the same order as the original
links. Opaque redirects can produce null. URLs are parsed without navigation.
Failed fetches expose network_failures for timeouts and TLS errors. tls_detail
is populated only from observed TLS failures. A generic deadline is not proof
of a specific socket or DNS failure.

Google requests through search.one_search expose the source provider,
results, result_count, partial, cached, cache_age_ms and unresolved_count.
A null URL is not an instruction to construct or fetch a guessed link.
PACING_LIMIT identifies upstream rest or circuit-breaker events separately
from network deadlines.

For Google results, show fetched_at and distinguish stale responses from
fresh cache hits. Surface refresh_error on a stale hit. On failure,
retry_after_ms indicates when to try again and upstream_skipped indicates
a local cooldown. Do not describe cached results as new external calls.

For One Search Google requests, display actual_engine, requested_engine,
fallback_used and fallback_reason together. Yahoo or Bing results never
count as Google hits. For a single site: filter, search.web and structured
One Search replies surface up to five distinct recommended_results with
one-based original_rank. NO_VERIFIED_URL means no matching direct hostname
was established. Do not promote a snippet or unrelated domain in its place.

For search.web, use destination_urls at the same indices as raw_body.results.
The optional link_recovery.links array holds confirmed Google redirect targets.
Unresolved entries stay null. lexical_match.top_matches includes resolved URLs.
A resolved address is not evidence that the final page was fetched.
Site recommendations prefer the specified host and its www alias over other subdomains before selecting five entries. Raw ranking is unchanged.
Only integer indices into the original rows are used. A single site filter
also constrains suggestions if an upstream response includes domestic retry
results. Keep the provider data when no direct destination can be verified.

Apply catalog31.patch to web.mjs after catalog26.patch. Check the patch against
the installed copy first with `git apply --check catalog31.patch`. After applying
it, run `node --check web.mjs` and update chatgpt_categories.mjs in the same
release. Check that check.status mentions fleet selection once and deploy.versions
retains host and group guidance alongside the receipt check.

### Web write limits

Apply `catalog48.patch` after `catalog31.patch` to the private adapter with
SHA-256 `fd2a4ce247421cc4fe3c947da97f6c863a2f694b1a84f769f2bba32d26ab455c`.
Run `git apply --check catalog48.patch` first. Stage the matching
`feedback.mjs` with the adapter, check both modules with `node --check`
and run `node --test web/*.test.mjs` in the gateway repository.

The web adapter limits the entire serialized JSON request to 2 MiB and
each decoded write to 1 MiB of UTF-8 content. Count bytes, including
escaping and metadata in the JSON body. HTTP 413 can also come from an
upstream proxy with a smaller limit. Only the adapter's own parser returns
`REQUEST_TOO_LARGE` here. A parsed write over the content cap returns
`CONTENT_TOO_LARGE`, `content_bytes` and `write_attempted=false`.

For files and ordinary notes, 64 KiB is a suggested starting size per
chunk when splitting is necessary. Preserve UTF-8 character boundaries
and check the full encoded request. Create once. Verify the receipt on the
same host and destination before appending. For files, use the latest
successful version token. For notes, check verification status and keep
the original vault and path. On an uncertain result, read back before
retrying. A wiki page must fit in one create operation.

For `VERSION_MISMATCH`, compare the current contents and `files.read`
metadata with the intended edit before using another version token.
For `WRITE_OUTCOME_UNKNOWN`, the data may already be present. Verify the
result on the original host before deciding whether to retry. These codes
are preserved in the web response even for older text-only conflict errors.

The adapter using `catalog48.patch` reads known file and note errors from
MCP `data.error_code` for codes `-32602` and `-32603`. An accompanying
`reason_code` must agree. Extra fields are discarded. For older endpoints
without error data, only a leading code after known transport headers or
the exact previous stale-version sentence is recognized. Keep
`feedback.mjs` in sync with Gateway when adding a new reason.

### Earlier adapter with a 64 KiB JSON parser

The older adapter with SHA-256
`96ed3f792148e027cefa0407a73efc7d4cc35eefc809ddb92d5132fe77a7d3d8`
uses a separate patch. For that exact file, stage a private copy alongside
its original category adapter, `feedback.mjs` and `legacy64.mjs`. Verify the
base hash and run `git apply --check legacy64.patch` from the staging
directory before applying it there. The resulting `web.mjs` should have
SHA-256 `6d44ee955f3455058d2bedc30577548c43f4a0ec537649b3ccaab35a82040691`.
Keep this variant separate from the `catalog48.patch` chain. Newer adapters
already contain a different parser and error handling.

The route retains its bearer middleware before parsing. The older adapter
now uses the same 2 MiB JSON limit and 1 MiB decoded write limit as the
newer adapter. It checks the resolved tool before invoking a write and
includes byte and retry guidance in tool descriptions. Category requests
can list tools to resolve a name even when the write is rejected.

Check syntax with `node --check` for each staged module and run
`node --test web/*.test.mjs` in the repository. In an isolated HTTP test,
send a synthetic 91,520-byte CSV in a 99,289-byte JSON call. The old parser
returned HTTP 413. The updated parser accepts this size. Also verify the
exact caps, a one-byte excess at each cap, invalid JSON and denial before
parsing. No part of the patch changes the proxy, authentication policy,
tool approval settings or storage permissions.

### Current category visibility and executor status

The outer menu can remain cached. For Exec, read the current inner tool
description and `target_pc` choices, then check the returned `executed_on`.
The category description cannot promise a specific default PC. A client
with only uncategorized tools still gets the normal category input contract.
Use `joons_other` for those tools and pass the exact listed name.

The resolver checks membership in the current client's catalog first. When
the availability snapshot explicitly marks that tool unavailable, the
category returns `EXECUTOR_UNAVAILABLE`, the recorded reason and
`dispatched=false`. This covers both a native category and a cached Gateway
alias. No downstream tool call or automatic retry follows. A catalog read
can still occur during resolution. Refresh the snapshot after an executor
is installed or reconfigured. An absent flag leaves availability unverified.
This is a web category check. The upstream authorization and approval rules
still apply to every dispatched call.

### Offline request size checks

Use `node web/write-preflight.mjs < request.json` before sending one UTF-8
JSON-RPC `tools/call` request. To check a smaller transport cap in bytes,
use `node web/write-preflight.mjs 65536 < request.json`. Use a protected
local input or pipe the serialized bytes over standard input. Do not put
credentials or document text on the command line. Node 22 or newer is
recommended. The script requires only built-in modules and `feedback.mjs`.
It never calls a tool or prints the request, path, content or version.

- Exit 0 means the supplied bytes fit the configured request and content
  limits. The check does not validate approvals, tool access or paths.
- Exit 1 means a limit was exceeded. `COMPACT_AND_RECHECK` suggests compact
  serialization. `NO_ROOM` means a complete plan cannot fit. `REDUCE_PAGE`
  is for create-only wiki pages. `SPLIT_AND_RECHECK` provides a preview of
  consecutive UTF-8 byte ranges with an exclusive `end_byte`.
- Exit 2 means the input could not be checked. Use direct `files.write`,
  `notes.write`, `wiki.write`, a matching Files or Obsidian category, or
  `menu.call` with a supported name. The tool accepts one request at a time.

The measured input includes all whitespace. Planned requests assume compact
`JSON.stringify` output, the same envelope and up to 64 KiB of content per
part. The preview lists the first 256 ranges and sets `truncated` if more
remain. Never treat a partial preview as a complete upload. Check every
actual request again, including changed IDs, metadata and escaping. Measure
the uncompressed JSON body separately from any outer transport limit.

Keep the same host and path throughout. Create once, then append only after
checking the prior receipt. Both Files and Notes estimates reserve room
for a current SHA-256 version field on each append. Plans assume a guarded
append, even if the original request lacked a token. Use the latest
verified token for the same target. A complete `notes.read` can return
this value. A truncated preview cannot. With an authorized absolute path
use `files.read` in info mode. The gateway checks the target's declared
string field before forwarding a guarded append. An incompatible target
requires an upgrade. Never drop a requested guard to make a call succeed.
Before resuming a Notes write, compare the saved prefix and check for
truncation or lossy decoding. Stop if the result is uncertain. A preview never authorizes a
write or an automatic retry.

When search.web reports source_checks.github_title_conflicts, the listed
zero-based indices are excluded from site, court and lexical recommendations.
The original response, destination URLs and upstream positions remain available
for inspection. An unflagged result still needs source verification.

### Filtered pages

For a routed web result, the zero-based `index` addresses the visible
`raw_body.results` array. When the Search module supplies a complete,
strictly increasing `result_quality.original_indices` array inside the
upstream count, `original_rank` records the original one-based rank.
Older workers or invalid maps keep the visible ranking. Both the site and
Korean court previews follow this rule.

### Directory misses and completed ripgrep searches

The web adapter accepts both the Files label `rg` and Obsidian's
`ripgrep (fallback: Obsidian app search not used)` label. Only an unambiguous,
complete, empty response to `notes.search_rg` or `files.search` can translate
exit 1 to `ok=true` and `match_count=0`. The raw exit code remains 1.
An invalid regex, truncated results, an upstream error or a diagnostic must
remain a failure. Exit 0 and its matches and page cursor stay unchanged.

For `files.list` inspect `reason_code`. A missing directory is
`PATH_NOT_FOUND`, including a missing optional `.obsidian` configuration
directory. A client can still normalize the outer code. Check the selected
PC, the vault root and any custom configuration folder. Absence alone does
not establish which settings the application uses. The gateway creates no
directory. The typed module code survives in `module_error_code` when
available. Older versions require the exact path and old missing-path
diagnostic. An empty path, a file and an unsupported mode remain invalid.

Stage `tool-outcomes.patch` on a copy of the private `j3_fixes.mjs`
with SHA-256 `18b224fd850cf2df05d196e98b23d5d9b4c598f28090b886b8cd7b477ad4e8f5`.
This is a zero-context patch for that exact version. Retain the matching
`chatgpt_tool_names.mjs` and copy this revision's `feedback.mjs` alongside.
Verify the patched adapter SHA-256
`ef11c4b258cb2bf73d86b52ccfc50c2ed3c81a3ca5bf88531a9c983506b681e4`.
Run `node --test web/*.test.mjs` in this repository and
`node web/tool-outcomes.test.mjs /path/to/staged/j3_fixes.mjs` against
the complete adapter. The latter includes integration checks for the
catalog, argument preflight and the JSON error envelope. Keep the original
pair available for rollback. Verify the authenticated client after reload.

### Scholarly lookups

`search.crossref` is a keyword search. A standalone simple DOI query adds
`doi_check.status=candidates_only` and an optional single-work URL. The
gateway never follows that URL. Explicitly call `fetch.jina` for the
Crossref work. Compare the returned `message.DOI` with the requested
identifier. Verify authors, title, year and publication type separately.
No rows are moved or removed. `search.guide` exposes `academic_guidance`
separately so its original text, character count and revision stay intact.

Only a complete successful single-work response can set
`doi_check.exact_match=true`. A different DOI sets it to false.
Missing records, rate limits, service failures, partial responses and
keyword searches leave it null. A 404 from the reader itself does not
prove that Crossref lacks a record. Stop on rate limits. Unrecognized DOI
forms and other sites continue through the existing reader unchanged.

Apply `academic.patch` as a zero-context patch to a private staging copy
of the adapter after `tool-outcomes.patch`. Require the exact input digest
`ef11c4b258cb2bf73d86b52ccfc50c2ed3c81a3ca5bf88531a9c983506b681e4`
and patched digest
`51ea6ea310f1091fd115e0fec788736fca406223e201c3891fd2af5e8b236325`.
Use this revision's `feedback.mjs` beside it. Run the web suite, then
`node web/academic.test.mjs /path/to/staged/j3_fixes.mjs` and the adapter
test above. Keep a copy of the prior pair for rollback. Check the published
menu, keyword response, single-work response and target through MCP.

### Exec responses

A bulk `exec.env` call returns the names of variables and a literal
`[REDACTED]` for every value. A single lookup preserves presence and
absence. Only the three explicitly named system attributes in the menu
can return a raw value, subject to format validation. Use `exec.which`
for executable discovery. Build a fresh response for this tool, including
when a legacy module sends extra content or an error. Failed lookups
retain their recognized status without disclosing the upstream payload.

Treat `exec.run` with `timed_out=true` as a TIMEOUT even if the shell
exit code is zero or absent. Preserve the partial output and exit code.
Check the prior effects of a command before considering a new run.

For the adapter after `academic.patch`, verify the input SHA-256 is
`51ea6ea310f1091fd115e0fec788736fca406223e201c3891fd2af5e8b236325`.
Apply `environment.patch` with zero context in staging. Expect
`aa92fd7992b98c3169f3d634276d9918d82ebc9fca691bc67fe00a1723492f17`.
Run `node web/environment.test.mjs /path/to/staged/j3_fixes.mjs`
and the full web suite with synthetic data. Deploy the matching pair.

### Provider validation and response evidence

Apply `provider.patch` with zero fuzz to the private adapter after the
environment change. Deploy `feedback.mjs` from this commit with the patched
adapter. The patch expects adapter SHA-256
`aa92fd7992b98c3169f3d634276d9918d82ebc9fca691bc67fe00a1723492f17`
and produces
`59d1068d942c0aae953edbbc921cab53c4d71e189d92e168a9c3905de6314cc9`.
The paired feedback file has SHA-256
`9a3675445fd92609e6c97ae065b452bdbc3f82201ee56500688d150b834733b6`.

The adapter preserves SearXNG upstream errors and successful empty
responses. It explains category expansion when response rows identify
additional engines. Invalid filters report the field and allowed values.
Long input and platform-specific argument checks run before dispatch.
Windows CLI queries have a conservative limit of 4000 UTF-16 units and
8000 UTF-8 bytes. REST query values allow 15000 URL-encoded bytes.
A rejected request makes no automatic retry. Local validation marks its
own trace as unaudited. A module failure uses the gateway trace from
`_meta["joons/trace"]` when valid.

Environment lookup remains subject to approval. Its non-destructive
metadata describes a masked lookup. The execution policy is unchanged.
The URL preflight rejects literal special-use addresses and local names.
Workers still need to verify DNS and redirects at the outbound connection.
Only positive evidence of completed duplicate detection can make exit 11
a normal result. Review warnings and partial scans before using results.

Run `node --test web/*.test.mjs`. For each of `provider`, `environment`,
`academic` and `tool-outcomes`, run the corresponding web test with
the staged adapter file as its argument. The provider tests use local
fixtures, with no browser startup, queue submission or external request.
