# Contributing

Thanks for helping. The toolkit is deliberately small and will be ported to Rust
later, so changes that keep it small are the easiest to accept.

1. Open an issue first for anything larger than a bug fix.
2. Fork, branch and make your change.
3. Before opening a pull request, run:

   ```sh
   node --test
   npx --yes prettier --check .
   npx --yes markdownlint-cli2 "**/*.md"
   ```

4. Use only placeholder values in code, tests, docs and examples:
   `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `example.org`. Never
   real hostnames, addresses, tokens or keys. `test/scan.test.mjs` fails on
   private addresses outside those ranges.
5. Keep all HTTP in `src/unifi-api.mjs`. Everything else takes the client as an
   argument, so tests can inject a fake `fetch`.
6. Anything that writes must be a dry run by default, must only touch managed
   objects, and must return a rollback command.
7. Wrap prose in Markdown at 80 columns.
8. Keep pull requests focused, with a clear description of what changed and why.

By contributing you agree your contribution is licensed under Apache-2.0, the
project licence.
