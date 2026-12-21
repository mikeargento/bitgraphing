# The offline checker

`bitgraph-check.html` is one file that checks a BitGraph receipt in a browser with no network. Open it, then drop a
file and its receipt, a BitGraphed file on its own, or a receipt on its own. Its Content-Security-Policy blocks every
network request. It runs the same checks as a receipt page on bitgraph.ing, with `@mikeargento/bitgraph-verify`, and
accepts one enclave image, v16.

SHA-256 `d43e4d94e4571081e2d1547c7550b32269d2c268338513c106c779fcbd2fd18d`, listed in `SHA256SUMS`. The same file is
served at https://bitgraph.ing/bitgraph-check.html. Its BitGraph is `bitgraph-check.html.bitgraph.json`, which the
checker itself can check.

## Rebuild it

`source/` holds the checker, the verifier it bundles, and a lockfile pinning every dependency. With Node 20 or later:

```bash
cd checker/source
```

```bash
npm ci
```

```bash
node checker/build.mjs
```

The build prints the SHA-256 of `checker/dist/bitgraph-check.html`. It matches the one above.
