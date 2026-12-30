# Seattle executor inventory

The ChatGPT web service reads `availability.json` when its modification time changes. An entry with `available: false` blocks dispatch. A missing entry permits normal validation and authorization. It cannot certify an upstream call, rate budget, browser installation or remote PC.

## Inspect first

Run the reviewed script under the search service account on the Linux host.

```sh
node availability_probe.mjs --check search.one_search
node availability_probe.mjs --check
```

Neither command writes the menu. The first checks only the named executor. It returns `configured` and the tool name. The second reports all unavailable local executors and opens local TCP connections for port checks. The probe never executes adapters or submits searches. It reads only the environment of the identified search service. It does not report paths, credentials, URLs or raw process errors.

The process must be a unique `joons-search serve` with a matching Linux command name and executable. Both the original module directory and receipt-based release slots work. The service must remain identifiable throughout the check. A missing, unreadable, ambiguous or changing service fails the check. Resolve that condition before any refresh. Run during a stable deployment window with one writer.

For search programs an explicit binary setting takes precedence, including an empty or unusable override. Use an absolute path or an executable name on the service's absolute PATH entries. The probe checks regular files for execute access. Local Developer checks use the operator's PATH. A URL setting must be nonblank. ArchiveBox requires its CLI. A listening web port cannot establish that the CLI exists.

## Refresh one reviewed entry

An authorized operator can update one generated entry in a writable inventory directory. First retain a copy of the current menu and review its SHA-256, the exact tool, the active search revision and the preview. Use the digest of that reviewed copy. Keep the backup outside the web root.

```sh
node availability_probe.mjs --refresh-one search.one_search --expected-sha256 "$reviewed_sha256"
```

The command requires a pre-existing menu and rejects a changed digest or a manual entry. Other tools keep their existing decisions. A configured executor loses its generated unavailability entry. A missing executor receives a blocking reason. The original no-argument command replaces the entire inventory and is for a deliberate full regeneration only. Check for manual entries before using it.

Publishing uses a temporary file in the same directory and a rename. A symlink destination or a detected concurrent edit aborts publication. The probe preserves existing owner and mode. Recheck the category listing before trying an authorized call. If validation fails, compare the current file to the published copy and restore the backup only when no later change would be lost. A probe change alone does not update the running menu.

## Regression tests

Run `node --test web/*.test.mjs` in the checkout. The Linux-specific tests exercise synthetic process trees, stale digests, unusable overrides, read-only checks and single-entry updates. No production inventory is needed.
