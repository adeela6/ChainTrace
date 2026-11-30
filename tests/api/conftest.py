"""Makes the seeded demo-state fixtures available to API tests (used by test_misuse.py).

The other API tests build their own small apps and don't use these.
"""

from tests.seeded import seeded, seeded_template, seeded_with  # noqa: F401
