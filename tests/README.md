# Tests

`node tests/run.mjs [module numbers]` (needs Node and Playwright with Chromium).

It serves the site locally, stubs the three live feeds with fixtures, and for every built module:

- runs the page's own self-tests (`CFM.selftest()`): every terminal chip command, every answer check (right answer accepted, wrong rejected), every quiz, packet IPv4 checksums, and each interactive widget's own test;
- fails on any JavaScript error or console error;
- checks every link is https or in-page, and that each module lists at least four sources;
- checks nothing overflows a 390px phone screen.

It also checks the live feeds render (newest first, escaped, highest CVSS) and that the "open the live site" hint appears when feeds are blocked, and runs every module 6 Python solution with real CPython against its expected output.
