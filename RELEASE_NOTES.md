# breach-data-analyzer 1.0.1

A patch release:

- `validate-report` on a very deeply nested file prints one error line instead of a
  Python traceback.
- Control characters in file names are shown as escapes in error and status
  messages.
- A report over several files names each file that had no valid records.

Install from a checkout with `pip install .`, then run `breach-analyzer --help`.
