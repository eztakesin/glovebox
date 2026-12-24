#!/usr/bin/env node
import { main } from '../src/cli.mjs';

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (err) => {
    process.stderr.write(`glovebox: ${err.message}${err.hint ? `\n  ${err.hint}` : ''}\n`);
    process.exitCode = 1;
  },
);
