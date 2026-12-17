# Kokeshi Beanstalk

**See what an agent wants to change before you agree.** Compare current and proposed permissions on one screen. An assistant that could draft messages yesterday might now be able to send them without asking again. Kokeshi shows the individual changes and explains which combinations deserve a closer look.

## Start in the browser

Download this branch, extract it and open [index.html](index.html) locally. No installation, account or connected agent is required.

1. Select **Try example**. Compare the assistant’s file, network, command, approval, data, spending, messaging and retention settings.
2. Choose **Start over** and set the current permissions from the actual service. Use **Copy current to proposed** before changing the proposed column.
3. Review the broader permissions and outstanding warnings. Check the exact approved sites, commands, budgets and recipients in the service itself.
4. Save both profiles if you need to repeat the comparison. **Save report** exports the results. Keep the downloads private.

The tool reads only the declarations you give it. It cannot inspect effective privileges, enforce policy, grant access, execute instructions or stop an agent. A matching category can hide a change in scope. Never import an agent configuration file or paste credentials. Use the [permission profile format](PERMISSIONS.md).

## Use the same checks in a local workflow

From this checkout, use Node.js 22 or newer. No package installation is required.

```sh
node review.cjs --example
node review.cjs --check current.json proposed.json
node --test permissions.test.cjs review.test.cjs
```

With `--check`, exit code 2 requests review, 1 indicates an error and 0 means no configured rule requested review. No exit code authorizes an agent. The optional offline browser tests use Python Playwright with Chromium.

```sh
python3 review_browser.py
```

## Project history

The [earlier command-line guardian](https://github.com/darbybailey/kokeshi-beanstalk/tree/eaede82cc3f0ac95cc90d98cb2a982349152defa) is preserved separately. Its TypeScript commands, dependencies and packaging are unchanged. The new browser and Node entry points neither load nor run that code. This branch does not publish a package.

[MIT license](LICENSE) · PIP Projects Inc.
