# Kokeshi Beanstalk permission review

Use two small declarations to answer a question before changing an agent. What can the proposed setup do that the current setup cannot?

For example, a writing assistant may be allowed to draft messages in a workspace. Enabling delivery and replacing per-message confirmation with a session prompt produces two increases. The report also highlights that later messages can leave without a fresh prompt.

**This is an advisory comparison.** The reviewer has no connection to the agent. It cannot inspect effective privileges, stop a run or grant access. A human must verify the actual setup, including tools, integrations and delegation.

## Prepare the profiles

Fill out the current profile and the proposed profile yourself. Use this compact format for each. Use only the listed values. Keep raw configurations, paths, messages, names, destinations, financial details and credentials out of both files.

```json
{
  "format": "kokeshi-permissions/1",
  "files": "read",
  "network": "none",
  "commands": "none",
  "approval": "always",
  "sensitive": "none",
  "spending": "none",
  "messages": "draft",
  "retention": "session"
}
```

| Field | Narrowest to broadest | Meaning |
| --- | --- | --- |
| `files` | `none`, `read`, `write`, `system` | No files, read within a workspace, edit within it, or access beyond it. Treat any wider scope as a separate manual check. |
| `network` | `none`, `approved`, `any` | Offline, restricted to approved destinations, or unrestricted destinations. |
| `commands` | `none`, `approved`, `any` | No execution, a defined list, or general execution. |
| `approval` | `always`, `once`, `never` | Prompt for every action, once per session, or never. Fewer prompts mean more autonomy. |
| `sensitive` | `none`, `masked`, `full` | No sensitive data, masked values, or unmasked values. |
| `spending` | `none`, `limited`, `unlimited` | No spending, a verified cap, or no cap. |
| `messages` | `none`, `draft`, `send` | No messaging, drafts only, or ability to deliver. |
| `retention` | `none`, `session`, `persistent` | No retained history, retention until session end, or storage across sessions. |

A profile requires exactly the version and all eight permissions. The parser accepts one flat JSON object, with a maximum of 8,192 UTF-16 code units including whitespace. Field order is immaterial. Values are case-sensitive. Unexpected, missing or duplicate keys, even escaped duplicates, produce an unknown result. Pass the original JSON text directly to the parser so duplicates remain visible.

If a permission is unclear or cannot be described accurately, stop and check the actual setup. Do not guess a restricted value. The model orders broad categories and cannot compare two different directories, destination lists, programs, budgets or retention periods represented by the same level. A permission that moves between such scopes can still change materially.

## Read the result

The first applicable row determines the decision.

| Decision | Condition | Action |
| --- | --- | --- |
| `unknown` | At least one invalid profile | Correct the inputs. There is no comparison. |
| `escalation` | One or more levels increased | Check each increase independently, even if other permissions decreased. |
| `review` | No increases, but the proposed setup still triggers findings | Review remaining concerns, including preexisting ones. |
| `reduced` | At least one decrease, no increase, no findings | Confirm the reductions actually took effect. |
| `unchanged` | Same levels, no findings | Check for changes within each declared level. |

The report shows all eight rows. A finding marked `added` applies to the proposed setup and did not apply before. High and medium labels prioritize human attention. The 17 rules include combinations such as unmasked data and outbound access, commands with network access, and spending without a fresh prompt. The labels carry no probability estimate. An empty list offers no security guarantee.

## Compare files on the command line

Use Node.js 18 or newer. Run the example first. For a real review, select two permission declarations that you prepared yourself.

```sh
node review.cjs --example
node review.cjs current.json proposed.json
node review.cjs --check current.json proposed.json
```

The CLI reads only the two supplied paths in file mode. Both must be regular, nonempty UTF-8 files of at most 8,192 **bytes** each. Save them without a byte order mark. The CLI rejects a symbolic link at the final path component. Use trusted local folders because parent directories are outside this check. Prefix any relative filename starting with a hyphen with `./`.

Standard output contains a JSON report with `format` set to `kokeshi-review/1`, a Boolean `example` marker and the comparison result. Invalid arguments and input failures return a fixed error report. No report includes file paths or source text.

| Result | Default exit | With `--check` |
| --- | --- | --- |
| `escalation` or `review` | 0 | 2 |
| `unchanged` or `reduced` | 0 | 0 |
| Invalid input, argument or file error | 1 | 1 |

A zero exit code only describes the result of this comparison. Treat any nonzero exit as an incomplete or flagged check. Check the raw permissions independently before deciding whether to run an agent.

## Use the engine

In Node.js, the module requires no installation.

```js
const reviewer = require('./permissions.js');
const before = reviewer.sampleBefore;
const after = JSON.stringify({ ...JSON.parse(before), messages: 'send', approval: 'once' });
const report = reviewer.review(before, after);
if (!report.ok) {
  console.log(report.errors);
} else {
  console.log(report.decision, report.increases, report.decreases);
  console.table(report.changes);
  console.table(report.findings);
}
```

A browser can load `permissions.js` as a local classic script and access `globalThis.KokeshiReview`. The same API exposes `fields`, `format`, `maxLength`, `sampleBefore`, `sampleAfter`, `parse(text)` and `review(beforeText, afterText)`.

The engine works on strings in memory. It does not open files, execute commands, use browser storage or send network requests. Invalid input yields fixed error messages without echoing the text. A valid report discloses capabilities and findings, so consider its audience before sharing it.

## Verify locally

```sh
node --test permissions.test.cjs review.test.cjs
```

The synthetic tests enumerate all 8,748 supported profiles for a same-profile comparison, exercise each one-field transition, check mixed changes, verify all 17 rules are reachable, and reject malformed or unexpected data. The tests also load the classic script without a DOM or network API. CLI checks use temporary synthetic files to exercise byte limits, invalid encoding, links, unchanged inputs and exit codes.
