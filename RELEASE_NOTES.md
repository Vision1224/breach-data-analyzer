# breach-data-analyzer 1.0.0

Offline analysis of synthetic hash-frequency datasets, in bounded memory, using
only the Python standard library (3.9 to 3.13).

- Aggregates duplicates across files and reports frequency statistics as JSON,
  text and Markdown.
- Classifies malformed lines without ever storing their content.
- Refuses inputs that look like cracked-password lists. The limits of that check
  are written down in the README.

Install from a checkout with `pip install .`, then run `breach-analyzer --help`.
