# Contributing

1. Use Python 3.10+ and add no runtime dependencies.
2. Follow strict red-green-refactor TDD: add one failing `unittest`, run it, implement the minimum behavior, then run the full suite.
3. Keep scanning static; never import, execute, install, or invoke content from a target.
4. Keep behavior cross-platform across Windows, macOS, and Linux.
5. Never expose secret values in findings; use bounded, redacted evidence.
6. Run `PYTHONPATH=src python -m unittest discover -s tests -v` before submitting changes.
