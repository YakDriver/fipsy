# Waivers

A waiver records a decision about a use. A waived use keeps its class: a waiver can't make a use `approved`. It doesn't fail `fipsy scan`, and `fipsy-vet` gives it no diagnostic. The scan's JSON, text, and Markdown reports list it with its waiver. SARIF leaves it out ([Reports: SARIF](reports.md#sarif)). Waivers don't apply to [build checks](evidence.md#build-checks) or to `fipsy binary`.

There are two forms:

- a `//fipsy:waive` comment, at the use in the scanned source;
- a waiver block in `fipsy.hcl` or a waiver file, which matches uses by package and function, and names an owner.

`fipsy explain <rule>` prints both forms for a rule's uses.

## Comments

```go
sum := md5.Sum(body) //fipsy:waive non-security Content-MD5 header that the API requires

//fipsy:waive protocol RFC 6455 WebSocket handshake
h := sha1.Sum(key)
```

A waiver comment is a line comment that starts with `//fipsy:waive`, then a space or a tab, a category, white space, and a reason. The reason is the rest of the comment.

- **Line comments only.** A `/* */` comment isn't a waiver, and neither is `// fipsy:waive`, with a space after `//`. fipsy ignores both without a finding.
- **Category.** One of these. fipsy records the category and doesn't check that it fits the use, except for `verified`.

  | Category | For |
  |---|---|
  | `non-security` | Checksum, cache key, or identifier, with no security claimed. |
  | `protocol` | Algorithm that a protocol requires and that protects nothing, such as the WebSocket handshake. |
  | `legacy` | Decrypting or verifying existing data. |
  | `accepted-risk` | Risk that the program's owner accepts. |
  | `verified` | A use the program's owner checked is an approved service of the module, where fipsy couldn't decide, such as an HMAC whose key fipsy can't see. The reason gives the evidence, such as "each SigV4 signing key is 32 bytes". For an HMAC, HKDF, PBKDF2, or RSA use, the use's message and `unresolved` name the values to check. |

  A `verified` waiver can't waive a `not-allowed` or `outside-module` use, since neither is an approved service. A comment waives the other uses on its line and is a [`waiver-invalid`](reference/rules.md#waiver-invalid) finding for those. A block is a `waiver-invalid` finding at each such use it matches, even one that another waiver waives, with the block's file and line, and the block isn't unused. Like any waiver, it doesn't make the use `approved`: reports count verified uses apart from other waived ones, and the audit summary lists them under Verified approved.

- **Reason.** Required. A comment with no category, no reason, or another category is a [`waiver-invalid`](reference/rules.md#waiver-invalid) finding and waives nothing.
- **Line.** A comment after code applies to its own line. A comment that's the first thing on its line applies to the next line. Lines are counted in the file as it is, without `//line` adjustments. A comment whose line has no use is a [`waiver-unused`](reference/rules.md#waiver-unused) finding, so one on its own line above a blank line is unused.
- **Every use on the line.** A comment waives every use on its line, whatever the rule, including uses that are `approved` or `unassessed`. A use is on the line of its function's name.
- **Test files.** A comment in a `_test.go` file counts only when tests are included: `include_tests` or `--include-tests` for `fipsy scan`, and for `fipsy-vet` also its `-test` flag, which is on by default. Otherwise fipsy ignores it without a finding.
- **Dependencies.** A dependency's comments don't apply, except in the [owner's code](#the-owners-code) ([Dependencies](#dependencies)).

## Waiver blocks

```hcl
waiver "cache-keys" {
  package  = "example.com/app/internal/cache"
  uses     = ["crypto/sha1.Sum"]
  category = "non-security"
  reason   = "Cache keys. No security is claimed."
  owner    = "@app-team"
  expires  = "2027-06-30"
}
```

A waiver block is in `fipsy.hcl` or in a file that [`waiver_files`](configuration.md#waiver_files) names. [Configuration: Waiver blocks](configuration.md#waiver-blocks) says how blocks are validated.

| Attribute | Required | Meaning |
|---|---|---|
| label | yes | Name of the block, unique across `fipsy.hcl` and its waiver files. Reports identify the block by it. |
| `package` | no | Import path of the package that holds the use. |
| `uses` | no | Full function names. |
| `category` | yes | One of the [categories](#comments) above. |
| `reason` | yes | Why the use is acceptable. |
| `owner` | yes | Who answers for the decision. |
| `expires` | no | Last day the block applies, `YYYY-MM-DD` ([Expiry](#expiry)). |

A block needs `package`, `uses`, or both. With both, a use has to match both. Matching is exact:

- `package` is compared with the use's `package` as a whole import path. It doesn't cover the packages below it. An external test package's path ends in `_test`, such as `example.com/app/cache_test`.
- A use matches `uses` when its `function` equals one of the entries as a whole. There are no wildcards or prefixes.
- A block can't match by rule, file, or line. A comment is the only waiver for one line.

To find the names, run `fipsy scan` and read the use's `package` and `function` fields in the JSON report. The text report shows the function after the rule. A function's full name is the one `go/types` gives it:

| Use | `function` |
|---|---|
| Function | `crypto/md5.Sum` |
| Method on a pointer receiver | `(*crypto/sha3.SHA3).Write` |
| Method on a value receiver | `(crypto.Hash).New` |
| Code of an [implementation](reachability.md#implementations) | Full name of the function, `path.func@file.go:line:column` for a function literal, or `path.init` for its initialization |

## Precedence

A use takes the first waiver that applies, in this order:

1. `//fipsy:waive` comment on the use's line.
2. First matching block that hasn't expired, in load order: `fipsy.hcl`'s blocks in file order, then each waiver file's blocks in the order `waiver_files` lists the files. `fipsy.hcl`'s blocks come first wherever the `waiver_files` attribute is in the file.

An expired block doesn't stop a later block from waiving the use. The use's `waived` field records the waiver that applied. Its `name` is empty for a comment.

## Expiry

`expires` is the last day a block applies. On any later day it has expired. A block without `expires` never expires.

The day is today's local date, unless one of these sets it:

| Command | Flag |
|---|---|
| `fipsy scan` | `--date YYYY-MM-DD` |
| `fipsy-vet` | `-fipsy.date=YYYY-MM-DD` |

An invalid date is an error. `fipsy scan` records the day in the report's `inputs.date`. `go vet` caches results by source, tool, and flags, not by the day, so pass `-fipsy.date=$(date +%F)` to keep a cached result from outliving an expiry.

An expired block waives nothing. Each use it matches is a [`waiver-expired`](reference/rules.md#waiver-expired) finding, at the use, with the block's file and line in `waiver_file` and `waiver_line`. That holds even when a comment or another block waives the use, and for a dependency's use that is unreachable or guarded. An expired block that matches a use isn't also unused.

## Waiver problems

A problem with a waiver is one of three findings:

| Rule | Problem | Where |
|---|---|---|
| [`waiver-invalid`](reference/rules.md#waiver-invalid) | `//fipsy:waive` comment with no category, no reason, or an unknown category, which waives nothing. A `verified` comment or block that matches a `not-allowed` or `outside-module` use, which it doesn't waive ([Comments](#comments)). | At the comment. For a block, at the use, with the block's file and line. SARIF reports it once, at the block. |
| [`waiver-unused`](reference/rules.md#waiver-unused) | Comment whose line has no use, or a block that matches no use in the scanned packages or their dependencies. For a block whose `package` isn't in the build, the message says so. | At the comment or block. |
| [`waiver-expired`](reference/rules.md#waiver-expired) | Use that an expired block matches. | At the use. SARIF reports it once, at the block. |

A waiver problem always fails `fipsy scan`, whatever `fail_on` says, and can't be waived. A block that matches only uses that don't fail, such as `approved` or unreachable ones, is still used.

`fipsy-vet` reports invalid comments, unused comments, and expired blocks as diagnostics. It sees one package at a time, so it doesn't report unused blocks: only `fipsy scan` can tell that a block matches nothing in the whole program.

Errors in a block itself, such as a missing `owner` or an unknown category, aren't waiver problems. They're [configuration errors](configuration.md#errors), which stop the command.

## The owner's code

A waiver records the decision of the program's owner. The owner's code is:

- the main module, which in workspace mode is each module go.work uses;
- a module that a directory replaces, in a `replace` directive, when its module path is a main module's path or below it, such as `example.com/app/backend => ./backend` in module `example.com/app`.

Comments apply in every package of the owner's code, whether or not the patterns match it, and fipsy reports their problems, such as `waiver-invalid` and `waiver-unused`. A package that the patterns don't match is still a dependency: its uses get a reach state, so an unreachable use doesn't fail. Its files are named relative to the scanned directory when they're inside it, as a scanned package's are.

A directory that replaces a module with another path, such as a patched copy of a third party's module, isn't the owner's code: its comments are its authors'. Use waiver blocks for it.

In an [implementation](reachability.md#implementations) package, even the owner's, comments don't apply and aren't checked. fipsy doesn't read its references as uses, and gives the module one use, at code it picks, so a comment can't name it. Use a waiver block.

## Dependencies

A dependency's `//fipsy:waive` comments don't apply, and fipsy doesn't report them, except in the [owner's code](#the-owners-code). A waiver records the decision of the program's owner, not of a dependency's authors.

Waiver blocks apply to a dependency's uses as to the scanned packages':

- Set `package` to the dependency package's import path, not its Go module's path.
- A block applies to a dependency's use whatever its reach state. An unreachable or guarded use that a block matches counts as a match, so the block isn't unused.
- An [implementation](reachability.md#implementations)'s use is named by the code that holds it, and which code fipsy picks can change when the dependency or the program changes. A block with only `package` covers it whichever code fipsy picks.
- fipsy picks one implementation use for each set of matching blocks. So a block that covers one package of an implementation module doesn't waive another package's code. That package gets a use of its own.
- A block that waives an implementation's use doesn't waive the uses that the entry points reach [through it](reachability.md#uses-through-an-implementation). The block matches some of the implementation's code, which needn't be the code those uses are reached through, so each of them fails on its own until a waiver covers it.

A waived dependency use is listed with its waiver, like any other waived use.
